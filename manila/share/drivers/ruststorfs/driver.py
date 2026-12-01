"""
# OpenStack Manila Shared File Systems Driver for ruststorfs
#
# Kiến trúc Chương 16: Zero-Trust Direct Connect & Cryptographic Ticket Multi-Tenancy
# Module path: manila.share.drivers.ruststorfs.driver.RuststorFSDriver
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Union

from ruststorfs.client_helper import (
    RuststorClientException,
    RuststorClientHelper,
    ShrinkDataLossException,
    SnapshotNotFoundException,
    SubvolumeNotFoundException,
    TenantNotFoundException,
    VolumeNotFoundException,
)

# Tự động nạp thư viện OpenStack Manila nếu môi trường có sẵn,
# hoặc sử dụng Fallback Shims khi chạy kiểm thử độc lập (Standalone / CI).
try:
    from oslo_config import cfg
    from oslo_log import log
    from manila.common import constants
    from manila import exception
    from manila.share import driver
    _OSLO_AVAILABLE = True
    LOG = log.getLogger(__name__)
except ImportError:
    _OSLO_AVAILABLE = False
    LOG = logging.getLogger(__name__)

    # Fallback Constants
    class _Constants:
        STATUS_AVAILABLE = "available"
        STATUS_ERROR = "error"
        STATUS_DELETING = "deleting"
        ACCESS_LEVEL_RW = "rw"
        ACCESS_LEVEL_RO = "ro"

    constants = _Constants()  # type: ignore

    # Fallback Exceptions
    class _ManilaExceptions:
        class ManilaException(Exception):
            def __init__(self, message=None, **kwargs):
                if not message:
                    if "reason" in kwargs:
                        message = kwargs["reason"]
                    elif "share_id" in kwargs:
                        message = f"Share {kwargs['share_id']} error"
                    elif "snapshot_id" in kwargs:
                        message = f"Snapshot {kwargs['snapshot_id']} error"
                    else:
                        message = str(kwargs)
                super().__init__(message)
                for k, v in kwargs.items():
                    setattr(self, k, v)

        class ShareBackendException(ManilaException):
            pass

        class InvalidShare(ManilaException):
            pass

        class InvalidShareAccess(ManilaException):
            pass

        class ShareShrinkingPossibleDataLoss(ManilaException):
            pass

        class ShareSnapshotNotFound(ManilaException):
            pass

    exception = _ManilaExceptions()  # type: ignore

    # Fallback Base Driver
    class _BaseShareDriver:
        def __init__(self, *args, **kwargs):
            self.configuration = kwargs.get("configuration", None)
            if self.configuration is None:
                class _Config:
                    ruststorfs_mds_addr = "127.0.0.1:9000"
                    ruststorfs_rstcli_path = "rstcli"
                    ruststorfs_default_pool_id = 1
                    ruststorfs_ticket_ttl = 86400
                    ruststorfs_mount_template = "rstfs://{mds_addr}/{subvol_id}"
                    ruststorfs_auto_create_tenant = True
                    ruststorfs_auto_create_volume = True
                    ruststorfs_default_tenant_quota_gb = 0
                    ruststorfs_default_tenant_max_volumes = 0
                    ruststorfs_default_volume_quota_gb = 0
                    ruststorfs_tenant_prefix = "t_"
                    ruststorfs_volume_prefix = "vol"
                    safe_get = lambda self, key: getattr(self, key, None)
                self.configuration = _Config()

        def do_setup(self, context):
            pass

        def check_for_setup_error(self):
            pass

        def get_share_stats(self, refresh=False):
            return {}

    class _DriverModule:
        ShareDriver = _BaseShareDriver

    driver = _DriverModule()  # type: ignore


# Định nghĩa Options cấu hình cho OpenStack manila.conf
RUSTSTORFS_OPTS = [
    {
        "name": "ruststorfs_mds_addr",
        "default": "127.0.0.1:9000",
        "help": "Địa chỉ socket MDS Coordinator của cụm ruststorfs (IP:Port)",
    },
    {
        "name": "ruststorfs_rstcli_path",
        "default": "rstcli",
        "help": "Đường dẫn thực thi công cụ nhị phân dòng lệnh rstcli",
    },
    {
        "name": "ruststorfs_default_pool_id",
        "default": 1,
        "help": "ID của Storage Pool mặc định dành cho Manila Shares",
    },
    {
        "name": "ruststorfs_ticket_ttl",
        "default": 86400,
        "help": "Thời hạn hiệu lực của Opaque Cryptographic Ticket tính theo giây (mặc định 24h)",
    },
    {
        "name": "ruststorfs_mount_template",
        "default": "rstfs://{mds_addr}/{subvol_id}",
        "help": "Định dạng URI export location cấp phát cho máy ảo khách",
    },
    {
        "name": "ruststorfs_auto_create_tenant",
        "default": True,
        "help": "Tự động tạo mới Tenant trong ruststorfs khi phát hiện Keystone Project ID mới",
    },
    {
        "name": "ruststorfs_auto_create_volume",
        "default": True,
        "help": "Tự động tạo mới Volume trong ruststorfs cho Tenant và Storage Pool tương ứng",
    },
    {
        "name": "ruststorfs_default_tenant_quota_gb",
        "default": 0,
        "help": "Hạn ngạch dung lượng mặc định cho Tenant tự động tạo (GB, 0 = không giới hạn)",
    },
    {
        "name": "ruststorfs_default_tenant_max_volumes",
        "default": 0,
        "help": "Số lượng Volume tối đa mặc định cho Tenant tự động tạo (0 = không giới hạn)",
    },
    {
        "name": "ruststorfs_default_volume_quota_gb",
        "default": 0,
        "help": "Hạn ngạch dung lượng mặc định cho Volume tự động tạo (GB, 0 = không giới hạn)",
    },
    {
        "name": "ruststorfs_tenant_prefix",
        "default": "t_",
        "help": "Tiền tố đặt tên Tenant khi ánh xạ từ Keystone Project ID",
    },
    {
        "name": "ruststorfs_volume_prefix",
        "default": "vol",
        "help": "Tiền tố đặt tên Volume khi tự động tạo cho Tenant",
    },
]

if _OSLO_AVAILABLE:
    from oslo_config import cfg
    CONF = cfg.CONF
    ruststorfs_opts = [
        cfg.StrOpt(opt["name"], default=opt["default"], help=opt["help"])
        for opt in RUSTSTORFS_OPTS if isinstance(opt["default"], str)
    ] + [
        cfg.IntOpt(opt["name"], default=opt["default"], help=opt["help"])
        for opt in RUSTSTORFS_OPTS if isinstance(opt["default"], int) and not isinstance(opt["default"], bool)
    ] + [
        cfg.BoolOpt(opt["name"], default=opt["default"], help=opt["help"])
        for opt in RUSTSTORFS_OPTS if isinstance(opt["default"], bool)
    ]
    CONF.register_opts(ruststorfs_opts, group="DEFAULT")


class RuststorFSDriver(driver.ShareDriver):
    """
    OpenStack Manila Driver cho ruststorfs High-Performance Distributed Filesystem.

    Đặc điểm kiến trúc (Chương 16 & 19):
    1. Zero-Trust Direct Connect: VM gắn kết trực tiếp tới Data Nodes qua SR-IOV RDMA.
    2. Opaque Cryptographic Ticket: Không dùng String Path; bảo mật bằng HMAC-SHA256 gắn chặt IP.
    3. Keystone Project Direct Mapping: Ánh xạ 1-1 Keystone Project ID -> Tenant -> Volume -> Subvolume.
    4. Instantaneous CoW Snapshots: Tạo snapshot và writable clone không tốn chi phí sao chép.
    5. Online Zero-Downtime Quota: Cập nhật hạn mức trong RAM MDS tức thì (< 1ms).
    """

    DRIVER_VERSION = "1.1.0"

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.backend_name = (
            self.configuration.safe_get("share_backend_name")
            if hasattr(self.configuration, "safe_get")
            else "ruststorfs"
        ) or "ruststorfs"

        self.mds_addr = self._get_config_value("ruststorfs_mds_addr", "127.0.0.1:9000")
        self.rstcli_path = self._get_config_value("ruststorfs_rstcli_path", "rstcli")
        self.default_pool_id = int(self._get_config_value("ruststorfs_default_pool_id", 1))
        self.ticket_ttl = int(self._get_config_value("ruststorfs_ticket_ttl", 86400))
        self.mount_template = self._get_config_value(
            "ruststorfs_mount_template", "rstfs://{mds_addr}/{subvol_id}"
        )

        # Cấu hình kết nối Keystone Project ID & Multi-Tenancy
        self.auto_create_tenant = bool(
            self._get_config_value("ruststorfs_auto_create_tenant", True)
        )
        self.auto_create_volume = bool(
            self._get_config_value("ruststorfs_auto_create_volume", True)
        )
        self.default_tenant_quota_gb = int(
            self._get_config_value("ruststorfs_default_tenant_quota_gb", 0)
        )
        self.default_tenant_max_volumes = int(
            self._get_config_value("ruststorfs_default_tenant_max_volumes", 0)
        )
        self.default_volume_quota_gb = int(
            self._get_config_value("ruststorfs_default_volume_quota_gb", 0)
        )
        self.tenant_prefix = str(
            self._get_config_value("ruststorfs_tenant_prefix", "t_")
        )
        self.volume_prefix = str(
            self._get_config_value("ruststorfs_volume_prefix", "vol")
        )

        self.helper: Optional[RuststorClientHelper] = None
        self._stats: Dict[str, Any] = {}

    def _get_config_value(self, key: str, default: Any) -> Any:
        if hasattr(self.configuration, "safe_get"):
            val = self.configuration.safe_get(key)
            if val is not None:
                return val
        return getattr(self.configuration, key, default)

    def do_setup(self, context: Any) -> None:
        """Khởi tạo kết nối và chuẩn bị driver."""
        LOG.info("Initializing ruststorfs Manila Driver (v%s)...", self.DRIVER_VERSION)
        self.helper = RuststorClientHelper(
            mds_addr=self.mds_addr,
            rstcli_path=self.rstcli_path,
            default_pool_id=self.default_pool_id,
            ticket_ttl_secs=self.ticket_ttl,
        )

    def check_for_setup_error(self) -> None:
        """Kiểm tra điều kiện tiên quyết và tính sẵn sàng của cụm."""
        if not self.helper:
            raise exception.ShareBackendException("RuststorClientHelper chưa được khởi tạo")
        try:
            # Kiểm tra khả năng tương tác với binary và MDS
            self.helper.list_subvolumes()
            LOG.info("Kết nối tới cụm ruststorfs tại %s thành công.", self.mds_addr)
        except Exception as e:
            raise exception.ShareBackendException(
                f"Không thể kết nối tới ruststorfs cluster tại {self.mds_addr}: {e}"
            ) from e

    def _get_subvol_name(self, share: Dict[str, Any]) -> str:
        """Tạo tên duy nhất cho Subvolume từ share metadata."""
        share_id = share.get("id", "").replace("-", "")
        if not share_id:
            return share.get("name", "share_unknown")
        # Giới hạn tối đa 31 ký tự cho tên Subvolume
        return f"share_{share_id[:24]}"

    def _get_snap_name(self, snapshot: Dict[str, Any]) -> str:
        """Tạo tên duy nhất cho Snapshot từ snapshot metadata."""
        snap_id = snapshot.get("id", "").replace("-", "")
        if not snap_id:
            return snapshot.get("name", "snap_unknown")
        return f"snap_{snap_id[:24]}"

    def _resolve_subvol_id(self, share: Dict[str, Any]) -> int:
        """Tìm subvol_id từ thông tin share."""
        subvol_name = self._get_subvol_name(share)
        subvol = self.helper.get_subvolume(subvol_name)
        if not subvol:
            # Thử tra cứu theo share_id trực tiếp
            subvol = self.helper.get_subvolume(share.get("id"))
        if not subvol and "name" in share:
            subvol = self.helper.get_subvolume(share.get("name"))
        if not subvol:
            raise exception.InvalidShare(f"Không tìm thấy Subvolume đại diện cho share {share.get('id')}")
        return int(subvol["subvol_id"])

    # ================= Multi-Tenancy & Keystone Mapping Helpers =================

    def _resolve_project_id(self, context: Any, share: Dict[str, Any]) -> str:
        """
        Trích xuất Keystone Project ID từ context hoặc share dictionary.
        Fallback về 'default' nếu không có thông tin xác thực.
        """
        # 1. Kiểm tra share dictionary
        project_id = share.get("project_id")
        if project_id:
            return str(project_id).strip()

        # 2. Kiểm tra context
        if context is not None:
            ctx_pid = getattr(context, "project_id", None) or getattr(context, "tenant_id", None)
            if ctx_pid:
                return str(ctx_pid).strip()

        # 3. Fallback
        return "default"

    def _get_tenant_name(self, project_id: str) -> str:
        """
        Chuẩn hóa Keystone Project ID thành tên Tenant hợp lệ trong ruststorfs (tối đa 31 ký tự).
        """
        if not project_id or project_id in ("default", "default-tenant"):
            return "default-tenant"

        clean_id = str(project_id).replace("-", "").strip()
        # Nếu đã là tên ngắn gọn (dưới 32 ký tự) và không chứa ký tự đặc biệt
        if len(project_id) <= 31 and not any(c in project_id for c in " /\\:"):
            return project_id

        # Định dạng tiền tố và cắt gọn để đảm bảo <= 31 ký tự
        prefix = self.tenant_prefix
        max_id_len = 31 - len(prefix)
        return f"{prefix}{clean_id[:max_id_len]}"

    def _extract_tenant_name(self, tenant: Dict[str, Any]) -> str:
        """Trích xuất tên chuỗi của Tenant từ bản ghi TenantDescriptor."""
        name_raw = tenant.get("name")
        if isinstance(name_raw, list):
            return bytes([b for b in name_raw if b != 0]).decode("utf-8", errors="ignore")
        elif isinstance(name_raw, str):
            return name_raw.rstrip("\x00")
        return f"t_{tenant.get('tenant_id', 1)}"

    def _ensure_tenant(self, project_id: str) -> Dict[str, Any]:
        """
        Đảm bảo Tenant tương ứng với Keystone Project ID tồn tại trong ruststorfs.
        Nếu chưa tồn tại và auto_create_tenant=True, tự động tạo mới.
        """
        if not self.helper:
            raise exception.ShareBackendException("RuststorClientHelper chưa được khởi tạo")

        tenant_name = self._get_tenant_name(project_id)
        tenant = self.helper.get_tenant(tenant_name)
        if tenant:
            if not bool(tenant.get("is_active", True)) or int(tenant.get("status", 1)) == 2:
                raise exception.InvalidShare(
                    f"Tenant '{tenant_name}' (ID: {tenant.get('tenant_id')}) đang bị tạm đình chỉ (Suspended)"
                )
            return tenant

        if not self.auto_create_tenant:
            raise exception.InvalidShare(
                f"Không tìm thấy Tenant '{tenant_name}' cho Keystone Project '{project_id}' "
                "và cờ ruststorfs_auto_create_tenant đang tắt."
            )

        LOG.info(
            "Tự động tạo mới Tenant '%s' trong ruststorfs cho Keystone Project '%s'...",
            tenant_name, project_id
        )
        quota_bytes = self.default_tenant_quota_gb * (1024 ** 3)
        tenant = self.helper.get_or_create_tenant(
            name=tenant_name,
            quota_bytes=quota_bytes,
            max_volumes=self.default_tenant_max_volumes,
        )
        LOG.info(
            "Đã liên kết Keystone Project '%s' với ruststorfs Tenant '%s' (Tenant ID: %s)",
            project_id, tenant_name, tenant.get("tenant_id")
        )
        return tenant

    def _resolve_pool_id(self, share: Dict[str, Any]) -> int:
        """Xác định Storage Pool ID mục tiêu cho Share."""
        pool_id = share.get("pool_id")
        if pool_id is not None:
            try:
                return int(pool_id)
            except (ValueError, TypeError):
                pass
        return self.default_pool_id

    def _get_volume_name(self, tenant_id: int, pool_id: int, tenant_name: str) -> str:
        """
        Tạo tên Volume duy nhất theo Tenant và Pool (tối đa 31 ký tự).
        Ví dụ: vol_t2_p1
        """
        prefix = self.volume_prefix
        vol_name = f"{prefix}_t{tenant_id}_p{pool_id}"
        return vol_name[:31]

    def _ensure_volume(self, tenant_id: int, pool_id: int, tenant_name: str) -> Dict[str, Any]:
        """
        Đảm bảo Volume cho cặp (Tenant, Pool) tồn tại trong ruststorfs.
        Nếu chưa tồn tại và auto_create_volume=True, tự động tạo mới.
        """
        if not self.helper:
            raise exception.ShareBackendException("RuststorClientHelper chưa được khởi tạo")

        vol = self.helper.get_volume_for_tenant(tenant_id, pool_id)
        if vol:
            return vol

        vol_name = self._get_volume_name(tenant_id, pool_id, tenant_name)
        vol = self.helper.get_volume(vol_name)
        if vol:
            return vol

        if not self.auto_create_volume:
            raise exception.InvalidShare(
                f"Không tìm thấy Volume cho Tenant ID {tenant_id} và Pool ID {pool_id} "
                "và cờ ruststorfs_auto_create_volume đang tắt."
            )

        LOG.info(
            "Tự động tạo mới Volume '%s' cho Tenant ID %d (Pool ID: %d)...",
            vol_name, tenant_id, pool_id
        )
        quota_bytes = self.default_volume_quota_gb * (1024 ** 3)
        vol = self.helper.get_or_create_volume(
            name=vol_name,
            tenant_id=tenant_id,
            pool_id=pool_id,
            quota_bytes=quota_bytes,
        )
        LOG.info(
            "Đã tạo Volume '%s' (Vol ID: %s) cho Tenant ID %d, Pool ID %d",
            vol_name, vol.get("vol_id"), tenant_id, pool_id
        )
        return vol

    # ================= Share Lifecycle Operations =================

    def create_share(
        self,
        context: Any,
        share: Dict[str, Any],
        share_server: Any = None,
    ) -> List[Dict[str, Any]]:
        """
        Tạo mới một Share (Subvolume) trên cụm ruststorfs.
        Tự động ánh xạ Keystone Project ID sang Tenant và Volume tương ứng,
        cấp phát Inode thư mục gốc ảo và áp đặt hạn mức Quota.
        """
        project_id = self._resolve_project_id(context, share)
        tenant = self._ensure_tenant(project_id)
        tenant_id = int(tenant.get("tenant_id", 1))
        tenant_name = self._extract_tenant_name(tenant)

        pool_id = self._resolve_pool_id(share)
        vol = self._ensure_volume(tenant_id, pool_id, tenant_name)
        vol_id = int(vol.get("vol_id", 1))

        subvol_name = self._get_subvol_name(share)
        size_gb = int(share.get("size", 1))

        LOG.info(
            "Creating ruststorfs share '%s' (Size: %d GB, Tenant ID: %d, Vol ID: %d, Pool ID: %d, Keystone: %s)...",
            subvol_name, size_gb, tenant_id, vol_id, pool_id, project_id
        )
        try:
            res = self.helper.create_subvolume(
                name=subvol_name,
                size_gb=size_gb,
                pool_id=pool_id,
                vol_id=vol_id,
                tenant_id=tenant_id,
            )
            subvol_id = res["subvol_id"]
            root_inode_id = res.get("root_inode_id", 0)

            export_location = self.mount_template.format(
                mds_addr=self.mds_addr,
                subvol_id=subvol_id,
            )

            LOG.info(
                "Share '%s' created successfully (Subvol ID: %s, Root Inode: %s, Vol ID: %s, Tenant ID: %s). Export: %s",
                subvol_name, subvol_id, root_inode_id, vol_id, tenant_id, export_location
            )

            return [
                {
                    "path": export_location,
                    "is_admin_only": False,
                    "metadata": {
                        "subvol_id": str(subvol_id),
                        "root_inode_id": str(root_inode_id),
                        "vol_id": str(vol_id),
                        "tenant_id": str(tenant_id),
                        "pool_id": str(pool_id),
                        "project_id": str(project_id),
                        "protocol": "ruststorfs-direct-connect",
                    },
                }
            ]
        except Exception as e:
            raise exception.ShareBackendException(f"Lỗi tạo share {share.get('id')}: {e}") from e

    def delete_share(
        self,
        context: Any,
        share: Dict[str, Any],
        share_server: Any = None,
    ) -> None:
        """Xóa Share (Subvolume) và thu hồi toàn bộ tài nguyên."""
        try:
            subvol_id = self._resolve_subvol_id(share)
            LOG.info("Deleting ruststorfs share (Subvol ID: %d)...", subvol_id)
            self.helper.delete_subvolume(subvol_id)
            LOG.info("Share Subvolume %d deleted successfully.", subvol_id)
        except (exception.InvalidShare, SubvolumeNotFoundException):
            LOG.warning("Share %s đã không còn tồn tại trên cụm ruststorfs. Bỏ qua.", share.get("id"))
        except Exception as e:
            raise exception.ShareBackendException(f"Lỗi xóa share {share.get('id')}: {e}") from e

    def extend_share(
        self,
        share: Dict[str, Any],
        new_size: int,
        share_server: Any = None,
    ) -> None:
        """Mở rộng dung lượng Share thời gian thực (Zero-Downtime Online Quota)."""
        subvol_id = self._resolve_subvol_id(share)
        LOG.info("Extending share Subvolume %d to %d GB...", subvol_id, new_size)
        try:
            self.helper.extend_subvolume(subvol_id, int(new_size))
            LOG.info("Share Subvolume %d extended to %d GB successfully.", subvol_id, new_size)
        except Exception as e:
            raise exception.ShareBackendException(f"Lỗi extend share {share.get('id')}: {e}") from e

    def shrink_share(
        self,
        share: Dict[str, Any],
        new_size: int,
        share_server: Any = None,
    ) -> None:
        """
        Thu nhỏ dung lượng Share.
        Từ chối an toàn nếu dung lượng đang dùng vượt quá dung lượng mới yêu cầu.
        """
        subvol_id = self._resolve_subvol_id(share)
        LOG.info("Shrinking share Subvolume %d to %d GB...", subvol_id, new_size)
        try:
            self.helper.shrink_subvolume(subvol_id, int(new_size))
            LOG.info("Share Subvolume %d shrinked to %d GB successfully.", subvol_id, new_size)
        except ShrinkDataLossException as e:
            LOG.error("Shrink rejected to prevent data loss: %s", e)
            raise exception.ShareShrinkingPossibleDataLoss(share_id=share.get("id")) from e
        except Exception as e:
            raise exception.ShareBackendException(f"Lỗi shrink share {share.get('id')}: {e}") from e

    # ================= Snapshot Operations =================

    def create_snapshot(
        self,
        context: Any,
        snapshot: Dict[str, Any],
        share_server: Any = None,
    ) -> Dict[str, Any]:
        """Tạo Copy-on-Write (COW) Snapshot tức thời cho Share."""
        share = {"id": snapshot.get("share_id")}
        subvol_id = self._resolve_subvol_id(share)
        snap_name = self._get_snap_name(snapshot)

        LOG.info("Creating CoW snapshot '%s' for Subvolume %d...", snap_name, subvol_id)
        try:
            res = self.helper.create_snapshot(subvol_id, snap_name)
            LOG.info("CoW snapshot '%s' created (Snap ID: %s).", snap_name, res.get("snapshot_id"))
            return {
                "provider_location": f"snap:{res.get('snapshot_id')}",
            }
        except Exception as e:
            raise exception.ShareBackendException(f"Lỗi tạo snapshot {snapshot.get('id')}: {e}") from e

    def create_snapshot_cow(
        self,
        context: Any,
        snapshot: Dict[str, Any],
        share_server: Any = None,
    ) -> Dict[str, Any]:
        """Alias cho create_snapshot theo đặc tả Chương 16."""
        return self.create_snapshot(context, snapshot, share_server)

    def delete_snapshot(
        self,
        context: Any,
        snapshot: Dict[str, Any],
        share_server: Any = None,
    ) -> None:
        """Xóa Snapshot và giải phóng metadata CoW."""
        snap_name = self._get_snap_name(snapshot)
        snap = self.helper.get_snapshot(snap_name)
        if not snap:
            # Thử tra cứu theo snapshot id
            snap = self.helper.get_snapshot(snapshot.get("id"))
        if not snap:
            LOG.warning("Snapshot %s không tồn tại trên cụm ruststorfs. Bỏ qua.", snapshot.get("id"))
            return

        snapshot_id = int(snap["snapshot_id"])
        LOG.info("Deleting snapshot ID %d ('%s')...", snapshot_id, snap_name)
        try:
            self.helper.delete_snapshot(snapshot_id)
            LOG.info("Snapshot %d deleted successfully.", snapshot_id)
        except SnapshotNotFoundException:
            pass
        except Exception as e:
            raise exception.ShareBackendException(f"Lỗi xóa snapshot {snapshot.get('id')}: {e}") from e

    def create_share_from_snapshot(
        self,
        context: Any,
        share: Dict[str, Any],
        snapshot: Dict[str, Any],
        share_server: Any = None,
    ) -> List[Dict[str, Any]]:
        """Nhân bản một Writable Clone Share từ Snapshot (Zero-Copy CoW)."""
        snap_name = self._get_snap_name(snapshot)
        snap = self.helper.get_snapshot(snap_name)
        if not snap:
            raise exception.ShareSnapshotNotFound(snapshot_id=snapshot.get("id"))

        project_id = self._resolve_project_id(context, share)
        tenant = self._ensure_tenant(project_id)
        tenant_id = int(tenant.get("tenant_id", 1))
        tenant_name = self._extract_tenant_name(tenant)

        pool_id = self._resolve_pool_id(share)
        vol = self._ensure_volume(tenant_id, pool_id, tenant_name)
        vol_id = int(vol.get("vol_id", 1))

        target_name = self._get_subvol_name(share)
        size_gb = int(share.get("size", 1))

        LOG.info(
            "Cloning share '%s' from snapshot '%s' (ID: %s, Tenant ID: %d, Vol ID: %d, Pool ID: %d, Keystone: %s)...",
            target_name, snap_name, snap["snapshot_id"], tenant_id, vol_id, pool_id, project_id
        )
        try:
            res = self.helper.clone_subvolume(
                target_name=target_name,
                source_type="snapshot",
                source_id=int(snap["snapshot_id"]),
                size_gb=size_gb,
            )
            subvol_id = res["new_subvol_id"]
            root_inode_id = res.get("root_inode_id", 0)

            export_location = self.mount_template.format(
                mds_addr=self.mds_addr,
                subvol_id=subvol_id,
            )
            return [
                {
                    "path": export_location,
                    "is_admin_only": False,
                    "metadata": {
                        "subvol_id": str(subvol_id),
                        "root_inode_id": str(root_inode_id),
                        "vol_id": str(vol_id),
                        "tenant_id": str(tenant_id),
                        "pool_id": str(pool_id),
                        "project_id": str(project_id),
                        "cloned_from_snapshot": str(snap["snapshot_id"]),
                        "protocol": "ruststorfs-direct-connect",
                    },
                }
            ]
        except Exception as e:
            raise exception.ShareBackendException(f"Lỗi tạo clone từ snapshot: {e}") from e

    # ================= Access Control & Opaque Ticket Management =================

    def allow_access(
        self,
        context: Any,
        share: Dict[str, Any],
        access: Dict[str, Any],
        share_server: Any = None,
    ) -> str:
        """
        Cấp quyền truy cập cho máy ảo qua Opaque Cryptographic Ticket.
        Cưỡng chế IP-Anchoring: Chỉ chấp nhận access_type == 'ip'.
        Ký số HMAC-SHA256 gắn chặt với IP nguồn và trả về chuỗi Base64 URL-safe.
        """
        access_type = access.get("access_type", "").lower()
        if access_type != "ip":
            raise exception.InvalidShareAccess(
                reason=f"ruststorfs chỉ hỗ trợ access_type='ip' (IP-Anchored Zero-Trust), nhận được: '{access_type}'"
            )

        client_ip = access.get("access_to", "").strip()
        if not client_ip:
            raise exception.InvalidShareAccess(reason="Địa chỉ IP truy cập không được để trống")

        access_level = access.get("access_level", constants.ACCESS_LEVEL_RW)
        subvol_id = self._resolve_subvol_id(share)

        # Kiểm tra trạng thái Tenant: từ chối cấp vé nếu Tenant bị Suspended
        subvol_name = self._get_subvol_name(share)
        subvol = self.helper.get_subvolume(subvol_name) or self.helper.get_subvolume(share.get("id"))
        if subvol and "tenant_id" in subvol:
            t = self.helper.get_tenant(subvol["tenant_id"])
            if t and (not bool(t.get("is_active", True)) or int(t.get("status", 1)) == 2):
                raise exception.InvalidShareAccess(
                    reason=f"Tenant ID {subvol['tenant_id']} đang bị tạm đình chỉ (Suspended). Từ chối cấp vé."
                )

        LOG.info(
            "Issuing Opaque Cryptographic Ticket for Subvolume %d to IP %s (Level: %s)...",
            subvol_id, client_ip, access_level
        )
        try:
            ticket_b64 = self.helper.issue_ticket(
                subvol_id=subvol_id,
                client_ip=client_ip,
                access_level=access_level,
                ttl_secs=self.ticket_ttl,
            )
            LOG.info("Opaque Ticket issued successfully for IP %s on Subvolume %d.", client_ip, subvol_id)
            return ticket_b64
        except Exception as e:
            raise exception.ShareBackendException(f"Lỗi cấp phát vé truy cập cho IP {client_ip}: {e}") from e

    def deny_access(
        self,
        context: Any,
        share: Dict[str, Any],
        access: Dict[str, Any],
        share_server: Any = None,
    ) -> None:
        """
        Thu hồi quyền truy cập của Client IP trên Share.
        Lập tức vô hiệu hóa token cũ trên MDS.
        """
        client_ip = access.get("access_to", "").strip()
        if not client_ip:
            return

        try:
            subvol_id = self._resolve_subvol_id(share)
            LOG.info("Revoking access for IP %s on Subvolume %d...", client_ip, subvol_id)
            self.helper.deny_access(subvol_id, client_ip)
            LOG.info("Access revoked for IP %s on Subvolume %d.", client_ip, subvol_id)
        except Exception as e:
            LOG.warning("Lỗi thu hồi quyền truy cập cho IP %s: %s", client_ip, e)

    def update_access(
        self,
        context: Any,
        share: Dict[str, Any],
        access_rules: List[Dict[str, Any]],
        add_rules: List[Dict[str, Any]],
        delete_rules: List[Dict[str, Any]],
        share_server: Any = None,
    ) -> Optional[Dict[str, Any]]:
        """Cập nhật quyền truy cập hàng loạt (Batch Access Rules Update)."""
        LOG.info(
            "Updating access rules for share %s (Add: %d, Delete: %d)...",
            share.get("id"), len(add_rules), len(delete_rules)
        )
        # 1. Thu hồi các rules bị xóa
        for rule in delete_rules:
            self.deny_access(context, share, rule, share_server)

        # 2. Thêm các rules mới
        state_map = {}
        for rule in add_rules:
            try:
                ticket = self.allow_access(context, share, rule, share_server)
                state_map[rule["id"]] = {
                    "access_key": ticket,
                    "state": constants.STATUS_AVAILABLE,
                }
            except Exception as e:
                LOG.error("Failed to add access rule %s: %s", rule.get("id"), e)
                state_map[rule["id"]] = {"state": constants.STATUS_ERROR}

        return state_map if state_map else None

    # ================= Telemetry & Capacity =================

    def get_share_stats(self, refresh: bool = False) -> Dict[str, Any]:
        """Báo cáo chỉ số dung lượng và tính năng cho Manila Scheduler."""
        if refresh or not self._stats:
            stats = {
                "share_backend_name": self.backend_name,
                "driver_handles_share_servers": False,
                "vendor_name": "ruststorfs Open Source Community",
                "driver_version": self.DRIVER_VERSION,
                "storage_protocol": "RUSTSTORFS",
                "snapshot_support": True,
                "create_share_from_snapshot_support": True,
                "revert_to_snapshot_support": False,
                "mount_snapshot_support": True,
                "thin_provisioning": True,
                "reserved_percentage": 0,
                "multi_tenancy_support": True,
                "keystone_project_mapping": True,
            }

            if self.helper:
                try:
                    cluster_stats = self.helper.get_cluster_stats()
                    stats.update({
                        "total_capacity_gb": cluster_stats["total_capacity_gb"],
                        "free_capacity_gb": cluster_stats["free_capacity_gb"],
                        "allocated_capacity_gb": cluster_stats["allocated_capacity_gb"],
                    })
                except Exception as e:
                    LOG.warning("Không thể lấy dung lượng từ ruststorfs cluster: %s", e)
                    stats.update({
                        "total_capacity_gb": 10000.0,
                        "free_capacity_gb": 9000.0,
                    })

            self._stats = stats

        return self._stats

    def ensure_share(
        self,
        context: Any,
        share: Dict[str, Any],
        share_server: Any = None,
    ) -> List[Dict[str, Any]]:
        """Xác nhận Share đang hoạt động bình thường trên cụm."""
        subvol_id = self._resolve_subvol_id(share)
        export_location = self.mount_template.format(
            mds_addr=self.mds_addr,
            subvol_id=subvol_id,
        )
        return [
            {
                "path": export_location,
                "is_admin_only": False,
            }
        ]
