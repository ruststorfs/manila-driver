"""
# ruststorfs Client Helper Module

Module hỗ trợ giao tiếp giữa OpenStack Manila Driver và cụm lưu trữ phân tán `ruststorfs`.
Cung cấp `RuststorClientHelper` điều phối các thao tác Subvolume Lifecycle và
quản lý Opaque Cryptographic Ticket qua binary `rstcli` (JSON mode) hoặc RPC trực tiếp.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from typing import Any, Dict, List, Optional

LOG = logging.getLogger(__name__)


class RuststorClientException(Exception):
    """Ngoại lệ cơ bản khi thao tác với ruststorfs cluster."""
    pass


class SubvolumeNotFoundException(RuststorClientException):
    """Ngoại lệ khi không tìm thấy Subvolume chỉ định."""
    pass


class SnapshotNotFoundException(RuststorClientException):
    """Ngoại lệ khi không tìm thấy Snapshot chỉ định."""
    pass


class ShrinkDataLossException(RuststorClientException):
    """Ngoại lệ khi dung lượng thực tế vượt quá dung lượng shrink mới."""
    pass


class TenantNotFoundException(RuststorClientException):
    """Ngoại lệ khi không tìm thấy Tenant chỉ định."""
    pass


class TenantAlreadyExistsException(RuststorClientException):
    """Ngoại lệ khi Tenant đã tồn tại."""
    pass


class VolumeNotFoundException(RuststorClientException):
    """Ngoại lệ khi không tìm thấy Volume chỉ định."""
    pass


class VolumeAlreadyExistsException(RuststorClientException):
    """Ngoại lệ khi Volume đã tồn tại."""
    pass


class RuststorClientHelper:
    """
    Trợ thủ điều khiển cụm ruststorfs phục vụ OpenStack Manila Driver.
    """

    @staticmethod
    def _extract_name(name_raw: Any) -> str:
        """Giải mã tên từ chuỗi hoặc mảng byte số nguyên do serde JSON serialize."""
        if isinstance(name_raw, list):
            return bytes([b for b in name_raw if b != 0]).decode("utf-8", errors="ignore")
        elif isinstance(name_raw, str):
            return name_raw.rstrip("\x00")
        return ""

    def __init__(
        self,
        mds_addr: str = "127.0.0.1:9000",
        rstcli_path: str = "rstcli",
        default_pool_id: int = 1,
        ticket_ttl_secs: int = 86400,
    ) -> None:
        self.mds_addr = mds_addr
        self.rstcli_path = rstcli_path
        self.default_pool_id = default_pool_id
        self.ticket_ttl_secs = ticket_ttl_secs
        self._resolved_rstcli: Optional[str] = None

    def _get_rstcli(self) -> str:
        """Xác định đường dẫn nhị phân rstcli thực tế."""
        if self._resolved_rstcli and os.path.exists(self._resolved_rstcli):
            return self._resolved_rstcli

        # 1. Kiểm tra trực tiếp đường dẫn cấu hình
        if os.path.isabs(self.rstcli_path) and os.path.exists(self.rstcli_path):
            self._resolved_rstcli = self.rstcli_path
            return self._resolved_rstcli

        # 2. Tìm trong PATH hệ thống
        which_path = shutil.which(self.rstcli_path)
        if which_path:
            self._resolved_rstcli = which_path
            return self._resolved_rstcli

        # 3. Tìm trong thư mục target/debug hoặc target/release của repository
        cur_dir = os.path.dirname(os.path.abspath(__file__))
        repo_root = os.path.abspath(os.path.join(cur_dir, "../../../.."))
        candidates = [
            os.path.join(repo_root, "target/debug/rstcli"),
            os.path.join(repo_root, "target/release/rstcli"),
        ]
        for c in candidates:
            if os.path.exists(c) and os.access(c, os.X_OK):
                self._resolved_rstcli = c
                return self._resolved_rstcli

        raise RuststorClientException(
            f"Không tìm thấy binary rstcli tại '{self.rstcli_path}' hoặc trong PATH."
        )

    def _exec_rstcli(self, args: List[str]) -> Dict[str, Any]:
        """Thực thi lệnh rstcli với cờ --json và giải mã JSON phản hồi."""
        bin_path = self._get_rstcli()
        cmd = [bin_path, "--mds-addr", self.mds_addr, "--json"] + args

        LOG.debug("Executing rstcli command: %s", " ".join(cmd))
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
            )
        except Exception as e:
            raise RuststorClientException(f"Lỗi khi thực thi {bin_path}: {e}") from e

        stdout = res.stdout.strip()
        stderr = res.stderr.strip()

        if res.returncode != 0:
            raise RuststorClientException(
                f"rstcli trả về mã lỗi {res.returncode}. Stderr: {stderr}. Stdout: {stdout}"
            )

        if not stdout:
            return {}

        try:
            return json.loads(stdout)
        except json.JSONDecodeError as e:
            raise RuststorClientException(
                f"Không thể parse JSON từ rstcli output: '{stdout}'. Lỗi: {e}"
            ) from e

    # ================= Tenant Management Operations =================

    def create_tenant(
        self,
        name: str,
        quota_bytes: int = 0,
        quota_inodes: int = 0,
        max_volumes: int = 0,
    ) -> Dict[str, Any]:
        """Tạo mới một Tenant trong cụm ruststorfs."""
        qb_str = f"{quota_bytes}B" if quota_bytes > 0 else "0"
        qi_str = str(quota_inodes)
        args = [
            "tenant", "create",
            name,
            "--quota-bytes", qb_str,
            "--quota-inodes", qi_str,
            "--max-volumes", str(max_volumes),
        ]
        res = self._exec_rstcli(args)
        if not res or ("tenant_id" not in res and res.get("status") != 0):
            raise RuststorClientException(f"Tạo Tenant '{name}' thất bại: {res}")
        return res

    def list_tenants(self) -> List[Dict[str, Any]]:
        """Lấy danh sách toàn bộ các Tenants."""
        args = ["tenant", "list"]
        res = self._exec_rstcli(args)
        if isinstance(res, list):
            return res
        return []

    def get_tenant(self, tenant_id_or_name: Any) -> Optional[Dict[str, Any]]:
        """Tra cứu Tenant theo ID hoặc Tên."""
        if not tenant_id_or_name:
            return None
        # Ưu tiên gọi tenant show
        try:
            res = self._exec_rstcli(["tenant", "show", str(tenant_id_or_name)])
            if isinstance(res, dict) and "tenant_id" in res:
                return res
        except Exception:
            pass

        # Fallback duyệt list_tenants
        tenants = self.list_tenants()
        for t in tenants:
            if str(t.get("tenant_id")) == str(tenant_id_or_name):
                return t
            if self._extract_name(t.get("name")) == str(tenant_id_or_name):
                return t
        return None

    def get_or_create_tenant(
        self,
        name: str,
        quota_bytes: int = 0,
        quota_inodes: int = 0,
        max_volumes: int = 0,
    ) -> Dict[str, Any]:
        """Lấy Tenant sẵn có hoặc tự động tạo mới nếu chưa tồn tại."""
        existing = self.get_tenant(name)
        if existing:
            return existing
        try:
            self.create_tenant(
                name=name,
                quota_bytes=quota_bytes,
                quota_inodes=quota_inodes,
                max_volumes=max_volumes,
            )
        except Exception as e:
            LOG.debug("create_tenant failed or tenant already exists: %s", e)
            existing = self.get_tenant(name)
            if existing:
                return existing
            raise
        t = self.get_tenant(name)
        if not t:
            raise RuststorClientException(f"Không thể truy xuất Tenant '{name}' sau khi tạo")
        return t

    def set_tenant_quota(
        self,
        tenant_id: int,
        quota_bytes: Optional[int] = None,
        quota_inodes: Optional[int] = None,
        max_volumes: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Cập nhật Quota hạn ngạch cho Tenant."""
        args = ["tenant", "set-quota", str(tenant_id)]
        if quota_bytes is not None:
            args.extend(["--quota-bytes", f"{quota_bytes}B"])
        if quota_inodes is not None:
            args.extend(["--quota-inodes", str(quota_inodes)])
        if max_volumes is not None:
            args.extend(["--max-volumes", str(max_volumes)])
        return self._exec_rstcli(args)

    def suspend_tenant(self, tenant_id: int) -> bool:
        """Tạm đình chỉ hoạt động Tenant."""
        res = self._exec_rstcli(["tenant", "suspend", str(tenant_id)])
        return bool(res)

    def resume_tenant(self, tenant_id: int) -> bool:
        """Phục hồi hoạt động Tenant."""
        res = self._exec_rstcli(["tenant", "resume", str(tenant_id)])
        return bool(res)

    # ================= Volume Management Operations =================

    def create_volume(
        self,
        name: str,
        tenant_id: int = 1,
        pool_id: Optional[int] = None,
        quota_bytes: int = 0,
        quota_inodes: int = 0,
    ) -> Dict[str, Any]:
        """Tạo mới Volume trong cụm ruststorfs thuộc về một Tenant và Pool."""
        pid = pool_id if pool_id is not None else self.default_pool_id
        qb_str = f"{quota_bytes}B" if quota_bytes > 0 else "0"
        qi_str = str(quota_inodes)
        args = [
            "volume", "create",
            name,
            "--tenant", str(tenant_id),
            "--pool", str(pid),
            "--quota-bytes", qb_str,
            "--quota-inodes", qi_str,
        ]
        res = self._exec_rstcli(args)
        if not res or ("vol_id" not in res and res.get("status") != 0):
            raise RuststorClientException(f"Tạo Volume '{name}' thất bại: {res}")
        return res

    def list_volumes(self, tenant_id: Optional[int] = None) -> List[Dict[str, Any]]:
        """Lấy danh sách các Volumes (lọc theo tenant_id nếu được chỉ định)."""
        args = ["volume", "list"]
        res = self._exec_rstcli(args)
        vols = res if isinstance(res, list) else []
        if tenant_id is not None:
            vols = [v for v in vols if int(v.get("tenant_id", 0)) == int(tenant_id)]
        return vols

    def get_volume(self, vol_id_or_name: Any) -> Optional[Dict[str, Any]]:
        """Tra cứu Volume theo ID hoặc Tên."""
        if not vol_id_or_name:
            return None
        # Ưu tiên gọi volume show
        try:
            res = self._exec_rstcli(["volume", "show", str(vol_id_or_name)])
            if isinstance(res, dict) and "vol_id" in res:
                return res
        except Exception:
            pass

        # Fallback duyệt list_volumes
        vols = self.list_volumes()
        for v in vols:
            if str(v.get("vol_id")) == str(vol_id_or_name):
                return v
            if self._extract_name(v.get("name")) == str(vol_id_or_name):
                return v
        return None

    def get_volume_for_tenant(
        self,
        tenant_id: int,
        pool_id: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Tìm Volume của Tenant gắn với Storage Pool cụ thể."""
        target_pool = pool_id if pool_id is not None else self.default_pool_id
        vols = self.list_volumes(tenant_id=tenant_id)
        for v in vols:
            pid = v.get("default_pool_id", v.get("pool_id"))
            if pid is not None and int(pid) == int(target_pool):
                return v
        return vols[0] if (vols and target_pool is None) else None

    def get_or_create_volume(
        self,
        name: str,
        tenant_id: int = 1,
        pool_id: Optional[int] = None,
        quota_bytes: int = 0,
        quota_inodes: int = 0,
    ) -> Dict[str, Any]:
        """Lấy Volume sẵn có cho Tenant/Pool hoặc tạo mới nếu chưa có."""
        target_pool = pool_id if pool_id is not None else self.default_pool_id
        existing = self.get_volume_for_tenant(tenant_id, target_pool)
        if existing:
            return existing
        existing = self.get_volume(name)
        if existing:
            return existing

        try:
            self.create_volume(
                name=name,
                tenant_id=tenant_id,
                pool_id=target_pool,
                quota_bytes=quota_bytes,
                quota_inodes=quota_inodes,
            )
        except Exception as e:
            LOG.debug("create_volume failed or already exists: %s", e)
            existing = self.get_volume(name) or self.get_volume_for_tenant(tenant_id, target_pool)
            if existing:
                return existing
            raise

        v = self.get_volume(name) or self.get_volume_for_tenant(tenant_id, target_pool)
        if not v:
            raise RuststorClientException(f"Không thể truy xuất Volume '{name}' sau khi tạo")
        return v

    def set_volume_quota(
        self,
        vol_id: int,
        quota_bytes: Optional[int] = None,
        quota_inodes: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Cập nhật Quota hạn ngạch cho Volume."""
        args = ["volume", "set-quota", str(vol_id)]
        if quota_bytes is not None:
            args.extend(["--quota-bytes", f"{quota_bytes}B"])
        if quota_inodes is not None:
            args.extend(["--quota-inodes", str(quota_inodes)])
        return self._exec_rstcli(args)

    # ================= Share / Subvolume Operations =================

    def create_subvolume(
        self,
        name: str,
        size_gb: int,
        pool_id: Optional[int] = None,
        quota_inodes: int = 0,
        vol_id: Optional[int] = None,
        tenant_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Tạo mới Subvolume với Quota dung lượng, Volume và Tenant."""
        pid = pool_id if pool_id is not None else self.default_pool_id
        size_str = f"{size_gb}GB" if size_gb > 0 else "0"
        args = [
            "subvolume", "create",
            name,
            "--pool", str(pid),
            "--size", size_str,
            "--quota-inodes", str(quota_inodes),
        ]
        if vol_id is not None:
            args.extend(["--vol", str(vol_id)])
        if tenant_id is not None:
            args.extend(["--tenant", str(tenant_id)])
        res = self._exec_rstcli(args)
        if res.get("status") != 0:
            raise RuststorClientException(f"Tạo Subvolume thất bại: {res}")
        return res

    def delete_subvolume(self, subvol_id: int) -> bool:
        """Xóa Subvolume trên MDS."""
        args = ["subvolume", "delete", str(subvol_id)]
        res = self._exec_rstcli(args)
        if res.get("status") == 2:
            raise SubvolumeNotFoundException(f"Subvolume ID {subvol_id} không tồn tại")
        if res.get("status") != 0:
            raise RuststorClientException(f"Xóa Subvolume thất bại: {res}")
        return True

    def list_subvolumes(self) -> List[Dict[str, Any]]:
        """Lấy danh sách các Subvolumes."""
        args = ["subvolume", "list"]
        res = self._exec_rstcli(args)
        if isinstance(res, list):
            return res
        return []

    def get_subvolume(self, subvol_id_or_name: Any) -> Optional[Dict[str, Any]]:
        """Tra cứu Subvolume theo ID hoặc Tên."""
        subvols = self.list_subvolumes()
        for s in subvols:
            # So khớp subvol_id số nguyên hoặc chuỗi
            if str(s.get("subvol_id")) == str(subvol_id_or_name):
                return s
            if self._extract_name(s.get("name")) == str(subvol_id_or_name):
                return s
        return None

    def extend_subvolume(self, subvol_id: int, new_size_gb: int) -> Dict[str, Any]:
        """Tăng hạn mức dung lượng Subvolume (Extend)."""
        new_size_str = f"{new_size_gb}GB"
        args = [
            "subvolume", "set-quota",
            str(subvol_id),
            "--quota-bytes", new_size_str,
        ]
        res = self._exec_rstcli(args)
        if res.get("status") != 0:
            raise RuststorClientException(f"Mở rộng Subvolume {subvol_id} thất bại: {res}")
        return res

    def shrink_subvolume(self, subvol_id: int, new_size_gb: int) -> Dict[str, Any]:
        """
        Thu hẹp hạn mức dung lượng Subvolume (Shrink).
        Kiểm tra an toàn: nếu used_bytes > new_size_bytes -> raises ShrinkDataLossException.
        """
        subvol = self.get_subvolume(subvol_id)
        if not subvol:
            raise SubvolumeNotFoundException(f"Không tìm thấy Subvolume {subvol_id}")

        used_bytes = int(subvol.get("used_bytes", 0))
        new_size_bytes = int(new_size_gb) * 1024 * 1024 * 1024

        if used_bytes > new_size_bytes:
            raise ShrinkDataLossException(
                f"Không thể thu nhỏ Subvolume {subvol_id}: Dung lượng đang dùng ({used_bytes} bytes) "
                f"vượt quá dung lượng mới yêu cầu ({new_size_bytes} bytes)."
            )

        new_size_str = f"{new_size_gb}GB"
        args = [
            "subvolume", "set-quota",
            str(subvol_id),
            "--quota-bytes", new_size_str,
        ]
        res = self._exec_rstcli(args)
        if res.get("status") != 0:
            raise RuststorClientException(f"Thu nhỏ Subvolume {subvol_id} thất bại: {res}")
        return res

    # ================= Snapshot & Clone Operations =================

    def create_snapshot(
        self,
        subvol_id: int,
        name: str,
        retention_secs: int = 0,
    ) -> Dict[str, Any]:
        """Tạo Snapshot CoW cho Subvolume."""
        args = [
            "snapshot", "create",
            "--subvol-id", str(subvol_id),
            "--name", name,
            "--retention-secs", str(retention_secs),
        ]
        res = self._exec_rstcli(args)
        if res.get("status") != 0:
            raise RuststorClientException(f"Tạo Snapshot cho Subvolume {subvol_id} thất bại: {res}")
        return res

    def delete_snapshot(self, snapshot_id: int) -> bool:
        """Xóa Snapshot của Subvolume."""
        args = ["snapshot", "delete", "--snapshot-id", str(snapshot_id)]
        res = self._exec_rstcli(args)
        if res.get("status") == 2:
            raise SnapshotNotFoundException(f"Snapshot ID {snapshot_id} không tồn tại")
        if res.get("status") != 0:
            raise RuststorClientException(f"Xóa Snapshot {snapshot_id} thất bại: {res}")
        return True

    def list_snapshots(self, subvol_id: int = 0) -> List[Dict[str, Any]]:
        """Lấy danh sách Snapshots (tất cả hoặc theo Subvolume)."""
        args = ["snapshot", "list", "--subvol-id", str(subvol_id)]
        res = self._exec_rstcli(args)
        if isinstance(res, list):
            return res
        return []

    def get_snapshot(self, snapshot_id_or_name: Any, subvol_id: int = 0) -> Optional[Dict[str, Any]]:
        """Tra cứu Snapshot theo ID hoặc Tên."""
        snaps = self.list_snapshots(subvol_id)
        for s in snaps:
            if str(s.get("snapshot_id")) == str(snapshot_id_or_name):
                return s
            if self._extract_name(s.get("name")) == str(snapshot_id_or_name):
                return s
        return None

    def clone_subvolume(
        self,
        target_name: str,
        source_type: str,
        source_id: int,
        size_gb: int = 0,
    ) -> Dict[str, Any]:
        """Tạo Writable Clone từ Snapshot hoặc Subvolume nguồn (CoW)."""
        size_str = f"{size_gb}GB" if size_gb > 0 else "0"
        args = [
            "subvolume", "clone",
            "--source-type", source_type,
            "--source-id", str(source_id),
            "--target-name", target_name,
            "--size", size_str,
        ]
        res = self._exec_rstcli(args)
        if res.get("status") != 0:
            raise RuststorClientException(f"Nhân bản Clone '{target_name}' thất bại: {res}")
        return res

    # ================= Multi-Tenancy & Access Rule Operations =================

    def issue_ticket(
        self,
        subvol_id: int,
        client_ip: str,
        access_level: str = "rw",
        ttl_secs: Optional[int] = None,
    ) -> str:
        """
        Cấp phát Opaque Cryptographic Ticket gắn chặt IP nguồn (HMAC-SHA256).
        Trả về chuỗi Base64 URL-safe của vé để gửi cho VM kết nối trực tiếp.
        """
        ttl = ttl_secs if ttl_secs is not None else self.ticket_ttl_secs
        perm = "ro" if access_level.lower() in ("ro", "read") else "rw"
        args = [
            "subvolume", "issue-ticket",
            str(subvol_id),
            "--client-ip", client_ip,
            "--ttl", str(ttl),
            "--perm", perm,
        ]
        res = self._exec_rstcli(args)
        if res.get("status") != 0 or "ticket" not in res:
            raise RuststorClientException(f"Cấp phát vé cho IP {client_ip} thất bại: {res}")
        return str(res["ticket"])

    def deny_access(self, subvol_id: int, client_ip: str) -> bool:
        """
        Thu hồi quyền truy cập của Client IP trên Subvolume (deny_access).
        Lập tức vô hiệu hóa các token cũ đã cấp cho IP này.
        """
        args = [
            "subvolume", "deny-access",
            str(subvol_id),
            "--client-ip", client_ip,
        ]
        res = self._exec_rstcli(args)
        if res.get("status") != 0:
            raise RuststorClientException(f"Thu hồi quyền truy cập IP {client_ip} thất bại: {res}")
        return True

    # ================= Telemetry & Capacity =================

    def get_cluster_stats(self) -> Dict[str, Any]:
        """Lấy thông tin dung lượng và thống kê cụm cho Manila Scheduler."""
        subvols = self.list_subvolumes()
        total_used_bytes = sum(int(s.get("used_bytes", 0)) for s in subvols)
        total_allocated_bytes = sum(int(s.get("quota_bytes", 0)) for s in subvols if int(s.get("quota_bytes", 0)) > 0)

        # Trả về ước lượng dung lượng (có thể mở rộng qua cluster df)
        total_capacity_gb = 10000.0  # 10 TB mặc định hoặc dựa trên Pool
        used_gb = total_used_bytes / (1024 ** 3)
        free_gb = max(0.0, total_capacity_gb - used_gb)

        return {
            "total_capacity_gb": total_capacity_gb,
            "free_capacity_gb": free_gb,
            "allocated_capacity_gb": total_allocated_bytes / (1024 ** 3),
            "subvolume_count": len(subvols),
        }
