#!/usr/bin/env python3
"""
Bộ kiểm thử toàn diện cho OpenStack Manila Driver của ruststorfs:
1. Unit Tests với Mock & Fallback Shims:
   - Cấu hình driver & kiểm tra tham số (do_setup, check_for_setup_error, get_share_stats).
   - Share Lifecycle (create_share, delete_share, extend_share, shrink_share).
   - Shrink Data Loss Defense: Từ chối shrink khi used_bytes > new_size.
   - Snapshots & Clones (create_snapshot_cow, delete_snapshot, create_share_from_snapshot).
   - Multi-tenancy Access Control (allow_access IP-Anchored, reject non-IP, deny_access).
   - Batch Update Access (update_access).
2. End-to-End Integration Test với live ruststorfs-mds và rstcli nhị phân:
   - Khởi động MDS trên cổng tạm thời.
   - Thực hiện tạo share, nâng quota, cấp Opaque Ticket, thẩm thực vé hợp lệ, thu hồi vé, kiểm tra từ chối truy cập, tạo CoW snapshot, clone share, xóa snapshot, xóa share.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

# Thêm python package path vào sys.path
_CUR_DIR = os.path.dirname(os.path.abspath(__file__))
_PY_DIR = os.path.abspath(os.path.join(_CUR_DIR, "../python"))
if _PY_DIR not in sys.path:
    sys.path.insert(0, _PY_DIR)

from manila.share.drivers.ruststorfs.driver import (
    RuststorFSDriver,
    constants,
    exception,
)
from ruststorfs.client_helper import (
    RuststorClientException,
    RuststorClientHelper,
    ShrinkDataLossException,
)


class MockConfiguration:
    """Mock đối tượng cấu hình Manila oslo.config."""

    def __init__(self, **kwargs):
        self.share_backend_name = kwargs.get("share_backend_name", "ruststorfs-manila")
        self.ruststorfs_mds_addr = kwargs.get("ruststorfs_mds_addr", "127.0.0.1:9000")
        self.ruststorfs_rstcli_path = kwargs.get("ruststorfs_rstcli_path", "rstcli")
        self.ruststorfs_default_pool_id = kwargs.get("ruststorfs_default_pool_id", 1)
        self.ruststorfs_ticket_ttl = kwargs.get("ruststorfs_ticket_ttl", 86400)
        self.ruststorfs_mount_template = kwargs.get(
            "ruststorfs_mount_template", "rstfs://{mds_addr}/{subvol_id}"
        )

    def safe_get(self, key: str) -> Any:
        return getattr(self, key, None)


class TestRuststorFSDriverUnit(unittest.TestCase):
    """Bộ unit test kiểm tra logic điều phối của RuststorFSDriver."""

    def setUp(self):
        self.conf = MockConfiguration()
        self.driver = RuststorFSDriver(configuration=self.conf)
        self.mock_helper = MagicMock(spec=RuststorClientHelper)
        self.driver.helper = self.mock_helper

        # Cấu hình Mock mặc định cho Tenant và Volume
        self.mock_helper.get_tenant.return_value = {
            "tenant_id": 1,
            "name": "default-tenant",
            "status": 1,
            "is_active": True,
        }
        self.mock_helper.get_or_create_tenant.return_value = {
            "tenant_id": 1,
            "name": "default-tenant",
            "status": 1,
            "is_active": True,
        }
        self.mock_helper.get_volume_for_tenant.return_value = {
            "vol_id": 1,
            "name": "vol_t1_p1",
            "tenant_id": 1,
            "default_pool_id": 1,
        }
        self.mock_helper.get_or_create_volume.return_value = {
            "vol_id": 1,
            "name": "vol_t1_p1",
            "tenant_id": 1,
            "default_pool_id": 1,
        }

    def test_driver_initialization_and_stats(self):
        """Kiểm tra khởi tạo cấu hình và báo cáo năng lực tới Manila Scheduler."""
        stats = self.driver.get_share_stats(refresh=True)
        self.assertEqual(stats["share_backend_name"], "ruststorfs-manila")
        self.assertEqual(stats["storage_protocol"], "RUSTSTORFS")
        self.assertTrue(stats["snapshot_support"])
        self.assertTrue(stats["create_share_from_snapshot_support"])
        self.assertTrue(stats["thin_provisioning"])
        self.assertTrue(stats["multi_tenancy_support"])
        self.assertTrue(stats["keystone_project_mapping"])
        self.assertEqual(stats["reserved_percentage"], 0)

    def test_keystone_project_id_extraction_and_naming(self):
        """Kiểm tra trích xuất Keystone Project ID từ context/share và chuẩn hóa tên Tenant."""
        # 1. Từ share dictionary (UUID)
        share1 = {"id": "s1", "project_id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        pid1 = self.driver._resolve_project_id(context=None, share=share1)
        self.assertEqual(pid1, "c9a6f662-8822-4a0b-967b-6c4ef7890123")
        name1 = self.driver._get_tenant_name(pid1)
        self.assertTrue(len(name1) <= 31)

        # 2. Từ context.project_id
        class MockContext:
            project_id = "ai-team-nlp"
        pid2 = self.driver._resolve_project_id(context=MockContext(), share={"id": "s2"})
        self.assertEqual(pid2, "ai-team-nlp")
        name2 = self.driver._get_tenant_name(pid2)
        self.assertEqual(name2, "ai-team-nlp")

        # 3. Fallback default
        pid3 = self.driver._resolve_project_id(context=None, share={"id": "s3"})
        self.assertEqual(pid3, "default")
        self.assertEqual(self.driver._get_tenant_name(pid3), "default-tenant")

    def test_create_share_lifecycle(self):
        """Kiểm tra tạo Share mới (Subvolume) và sinh Export Location."""
        self.mock_helper.create_subvolume.return_value = {
            "status": 0,
            "subvol_id": 10,
            "root_inode_id": 5001,
            "pool_id": 1,
            "epoch_id": 2,
        }

        share = {
            "id": "c9a6f662-8822-4a0b-967b-6c4ef7890123",
            "name": "ai-models-share",
            "size": 50,  # 50 GB
        }

        exports = self.driver.create_share(context=None, share=share)
        self.assertEqual(len(exports), 1)
        self.assertEqual(exports[0]["path"], "rstfs://127.0.0.1:9000/10")
        self.assertEqual(exports[0]["metadata"]["subvol_id"], "10")
        self.assertEqual(exports[0]["metadata"]["root_inode_id"], "5001")
        self.assertEqual(exports[0]["metadata"]["vol_id"], "1")
        self.assertEqual(exports[0]["metadata"]["tenant_id"], "1")
        self.assertEqual(exports[0]["metadata"]["project_id"], "default")
        self.assertEqual(exports[0]["metadata"]["protocol"], "ruststorfs-direct-connect")

        self.mock_helper.create_subvolume.assert_called_once_with(
            name="share_c9a6f66288224a0b967b6c4e",
            size_gb=50,
            pool_id=1,
            vol_id=1,
            tenant_id=1,
        )

    def test_create_share_auto_provisions_tenant_and_volume(self):
        """Kiểm tra tự động tạo Tenant và Volume khi tạo Share với Keystone Project ID mới."""
        share = {
            "id": "11111111-2222-3333-4444-555555555555",
            "name": "vision-models",
            "size": 100,
            "project_id": "proj-deeplearning-cv",
            "pool_id": 2,
        }

        # Tenant chưa có, được tạo mới
        self.mock_helper.get_tenant.return_value = None
        self.mock_helper.get_or_create_tenant.return_value = {
            "tenant_id": 10,
            "name": "proj-deeplearning-cv",
            "status": 1,
            "is_active": True,
        }

        # Volume chưa có, được tạo mới
        self.mock_helper.get_volume_for_tenant.return_value = None
        self.mock_helper.get_volume.return_value = None
        self.mock_helper.get_or_create_volume.return_value = {
            "vol_id": 25,
            "name": "vol_t10_p2",
            "tenant_id": 10,
            "default_pool_id": 2,
        }

        self.mock_helper.create_subvolume.return_value = {
            "status": 0,
            "subvol_id": 99,
            "root_inode_id": 12345,
            "pool_id": 2,
        }

        exports = self.driver.create_share(context=None, share=share)
        self.assertEqual(len(exports), 1)
        self.assertEqual(exports[0]["metadata"]["tenant_id"], "10")
        self.assertEqual(exports[0]["metadata"]["vol_id"], "25")
        self.assertEqual(exports[0]["metadata"]["pool_id"], "2")
        self.assertEqual(exports[0]["metadata"]["project_id"], "proj-deeplearning-cv")

        self.mock_helper.get_or_create_tenant.assert_called_once()
        self.mock_helper.get_or_create_volume.assert_called_once()
        self.mock_helper.create_subvolume.assert_called_once_with(
            name="share_111111112222333344445555",
            size_gb=100,
            pool_id=2,
            vol_id=25,
            tenant_id=10,
        )

    def test_create_share_reuses_existing_tenant_and_volume(self):
        """Kiểm tra tái sử dụng Tenant và Volume đã tồn tại cho cùng Keystone Project."""
        share = {
            "id": "22222222-3333-4444-5555-666666666666",
            "name": "audio-models",
            "size": 50,
            "project_id": "proj-nlp-team",
        }

        # Tenant đã tồn tại
        self.mock_helper.get_tenant.return_value = {
            "tenant_id": 7,
            "name": "proj-nlp-team",
            "status": 1,
            "is_active": True,
        }
        # Volume đã tồn tại
        self.mock_helper.get_volume_for_tenant.return_value = {
            "vol_id": 14,
            "name": "vol_t7_p1",
            "tenant_id": 7,
            "default_pool_id": 1,
        }
        self.mock_helper.create_subvolume.return_value = {
            "status": 0,
            "subvol_id": 105,
            "root_inode_id": 20001,
        }

        exports = self.driver.create_share(context=None, share=share)
        self.assertEqual(exports[0]["metadata"]["tenant_id"], "7")
        self.assertEqual(exports[0]["metadata"]["vol_id"], "14")
        self.assertEqual(exports[0]["metadata"]["project_id"], "proj-nlp-team")

        # Không tạo mới tenant hoặc volume
        self.mock_helper.create_tenant.assert_not_called()
        self.mock_helper.create_volume.assert_not_called()

    def test_create_share_rejects_suspended_tenant(self):
        """Kiểm tra từ chối tạo Share khi Tenant bị tạm đình chỉ (Suspended)."""
        share = {
            "id": "33333333-4444-5555-6666-777777777777",
            "project_id": "suspended-proj",
        }
        self.mock_helper.get_tenant.return_value = {
            "tenant_id": 9,
            "name": "suspended-proj",
            "status": 2,
            "is_active": False,
        }

        with self.assertRaises(exception.InvalidShare):
            self.driver.create_share(context=None, share=share)

    def test_allow_access_rejects_suspended_tenant(self):
        """Kiểm tra từ chối cấp vé Opaque Ticket khi Tenant của Share bị đình chỉ."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        access = {"access_type": "ip", "access_to": "198.51.100.50"}

        self.mock_helper.get_subvolume.return_value = {
            "subvol_id": 10,
            "tenant_id": 12,
        }
        self.mock_helper.get_tenant.return_value = {
            "tenant_id": 12,
            "status": 2,
            "is_active": False,
        }

        with self.assertRaises(exception.InvalidShareAccess):
            self.driver.allow_access(context=None, share=share, access=access)

    def test_extend_share(self):
        """Kiểm tra mở rộng hạn mức dung lượng Share (Zero-Downtime Online Quota)."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        self.mock_helper.get_subvolume.return_value = {"subvol_id": 10}

        self.driver.extend_share(share, new_size=100)
        self.mock_helper.extend_subvolume.assert_called_once_with(10, 100)

    def test_shrink_share_success(self):
        """Kiểm tra thu nhỏ Share an toàn khi used_bytes <= new_size."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        self.mock_helper.get_subvolume.return_value = {
            "subvol_id": 10,
            "used_bytes": 10 * 1024 * 1024 * 1024,  # 10 GB
        }

        # Thu nhỏ xuống 20 GB (10 GB used < 20 GB new) -> Thành công
        self.driver.shrink_share(share, new_size=20)
        self.mock_helper.shrink_subvolume.assert_called_once_with(10, 20)

    def test_shrink_share_prevent_data_loss(self):
        """Kiểm tra từ chối thu nhỏ Share khi used_bytes > new_size để bảo vệ dữ liệu."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        self.mock_helper.get_subvolume.return_value = {"subvol_id": 10}
        self.mock_helper.shrink_subvolume.side_effect = ShrinkDataLossException(
            "used_bytes exceeds requested size"
        )

        with self.assertRaises(exception.ShareShrinkingPossibleDataLoss):
            self.driver.shrink_share(share, new_size=5)

    def test_delete_share(self):
        """Kiểm tra xóa Share (Subvolume)."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        self.mock_helper.get_subvolume.return_value = {"subvol_id": 10}

        self.driver.delete_share(context=None, share=share)
        self.mock_helper.delete_subvolume.assert_called_once_with(10)

    def test_create_and_delete_snapshot(self):
        """Kiểm tra chu trình snapshot Copy-on-Write."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        snapshot = {
            "id": "a1b2c3d4-e5f6-7890-abcd-ef0123456789",
            "share_id": "c9a6f662-8822-4a0b-967b-6c4ef7890123",
        }

        self.mock_helper.get_subvolume.return_value = {"subvol_id": 10}
        self.mock_helper.create_snapshot.return_value = {"snapshot_id": 101}

        # 1. Create Snapshot CoW
        res = self.driver.create_snapshot(context=None, snapshot=snapshot)
        self.assertEqual(res["provider_location"], "snap:101")
        self.mock_helper.create_snapshot.assert_called_once_with(10, "snap_a1b2c3d4e5f67890abcdef01")

        # 2. Delete Snapshot
        self.mock_helper.get_snapshot.return_value = {"snapshot_id": 101}
        self.driver.delete_snapshot(context=None, snapshot=snapshot)
        self.mock_helper.delete_snapshot.assert_called_once_with(101)

    def test_create_share_from_snapshot(self):
        """Kiểm tra nhân bản Writable Clone Share từ CoW Snapshot."""
        share = {
            "id": "99999999-8888-7777-6666-555555555555",
            "size": 30,
        }
        snapshot = {
            "id": "a1b2c3d4-e5f6-7890-abcd-ef0123456789",
            "share_id": "c9a6f662-8822-4a0b-967b-6c4ef7890123",
        }

        self.mock_helper.get_snapshot.return_value = {"snapshot_id": 101}
        self.mock_helper.clone_subvolume.return_value = {
            "status": 0,
            "new_subvol_id": 25,
            "root_inode_id": 7001,
            "epoch_id": 5,
        }

        exports = self.driver.create_share_from_snapshot(
            context=None, share=share, snapshot=snapshot
        )
        self.assertEqual(len(exports), 1)
        self.assertEqual(exports[0]["path"], "rstfs://127.0.0.1:9000/25")
        self.assertEqual(exports[0]["metadata"]["subvol_id"], "25")
        self.assertEqual(exports[0]["metadata"]["cloned_from_snapshot"], "101")
        self.assertEqual(exports[0]["metadata"]["vol_id"], "1")
        self.assertEqual(exports[0]["metadata"]["tenant_id"], "1")
        self.assertEqual(exports[0]["metadata"]["project_id"], "default")

    def test_allow_access_ip_anchored_ticket(self):
        """Kiểm tra cấp phát vé Opaque Cryptographic Ticket cho VM IP."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        access = {
            "access_type": "ip",
            "access_to": "198.51.100.50",
            "access_level": "rw",
        }

        self.mock_helper.get_subvolume.return_value = {"subvol_id": 10}
        mock_ticket = "rst_ticket://eyJzdWJ2b2xfaWQiOjEwLCJjbGllbnRfaXAiOiIxMC4wLjEuNTAifQ=="
        self.mock_helper.issue_ticket.return_value = mock_ticket

        ticket_res = self.driver.allow_access(context=None, share=share, access=access)
        self.assertEqual(ticket_res, mock_ticket)
        self.mock_helper.issue_ticket.assert_called_once_with(
            subvol_id=10,
            client_ip="198.51.100.50",
            access_level="rw",
            ttl_secs=86400,
        )

    def test_allow_access_reject_non_ip(self):
        """Kiểm tra từ chối access_type không phải là 'ip' (cưỡng chế Zero-Trust IP-Anchored)."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        access = {
            "access_type": "user",  # Không hỗ trợ 'user' hay 'cert'
            "access_to": "alice",
        }

        with self.assertRaises(exception.InvalidShareAccess):
            self.driver.allow_access(context=None, share=share, access=access)

    def test_deny_access(self):
        """Kiểm tra thu hồi quyền truy cập của IP."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        access = {
            "access_type": "ip",
            "access_to": "198.51.100.50",
        }
        self.mock_helper.get_subvolume.return_value = {"subvol_id": 10}

        self.driver.deny_access(context=None, share=share, access=access)
        self.mock_helper.deny_access.assert_called_once_with(10, "198.51.100.50")

    def test_batch_update_access(self):
        """Kiểm tra batch sync access rules (update_access)."""
        share = {"id": "c9a6f662-8822-4a0b-967b-6c4ef7890123"}
        self.mock_helper.get_subvolume.return_value = {"subvol_id": 10}
        self.mock_helper.issue_ticket.return_value = "ticket_valid_b64"

        add_rules = [
            {"id": "rule-1", "access_type": "ip", "access_to": "198.51.100.60", "access_level": "rw"}
        ]
        delete_rules = [
            {"id": "rule-0", "access_type": "ip", "access_to": "198.51.100.50"}
        ]

        state_map = self.driver.update_access(
            context=None,
            share=share,
            access_rules=[],
            add_rules=add_rules,
            delete_rules=delete_rules,
        )

        self.mock_helper.deny_access.assert_called_once_with(10, "198.51.100.50")
        self.mock_helper.issue_ticket.assert_called_once_with(
            subvol_id=10, client_ip="198.51.100.60", access_level="rw", ttl_secs=86400
        )
        self.assertIn("rule-1", state_map)
        self.assertEqual(state_map["rule-1"]["state"], constants.STATUS_AVAILABLE)
        self.assertEqual(state_map["rule-1"]["access_key"], "ticket_valid_b64")

    def test_client_helper_tenant_and_volume_methods(self):
        """Kiểm tra các phương thức quản lý Tenant và Volume của RuststorClientHelper."""
        helper = RuststorClientHelper(mds_addr="127.0.0.1:9000")
        with patch.object(helper, "_exec_rstcli") as mock_exec:
            # 1. create_tenant
            mock_exec.return_value = {"tenant_id": 5, "status": 0}
            res = helper.create_tenant("test-tenant", quota_bytes=1073741824, max_volumes=10)
            self.assertEqual(res["tenant_id"], 5)
            mock_exec.assert_called_with([
                "tenant", "create", "test-tenant",
                "--quota-bytes", "1073741824B",
                "--quota-inodes", "0",
                "--max-volumes", "10",
            ])

            # 2. list_tenants
            mock_exec.return_value = [{"tenant_id": 1, "name": "default-tenant"}]
            tenants = helper.list_tenants()
            self.assertEqual(len(tenants), 1)

            # 3. create_volume
            mock_exec.return_value = {"vol_id": 15, "status": 0}
            vol_res = helper.create_volume("vol_t5_p1", tenant_id=5, pool_id=1)
            self.assertEqual(vol_res["vol_id"], 15)
            mock_exec.assert_called_with([
                "volume", "create", "vol_t5_p1",
                "--tenant", "5",
                "--pool", "1",
                "--quota-bytes", "0",
                "--quota-inodes", "0",
            ])

            # 4. list_volumes
            mock_exec.return_value = [
                {"vol_id": 1, "tenant_id": 1},
                {"vol_id": 15, "tenant_id": 5},
            ]
            vols = helper.list_volumes(tenant_id=5)
            self.assertEqual(len(vols), 1)
            self.assertEqual(vols[0]["vol_id"], 15)


class TestRuststorFSDriverLiveIntegration(unittest.TestCase):
    """
    Kiểm thử tích hợp đầu cuối toàn diện giữa RuststorFSDriver và cụm live MDS daemon.
    """

    @classmethod
    def setUpClass(cls):
        # 1. Tìm cổng mạng tự do
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            cls.mds_port = s.getsockname()[1]
        cls.mds_addr = f"127.0.0.1:{cls.mds_port}"

        # 2. Thư mục tạm cho WAL
        cls.temp_dir = tempfile.mkdtemp(prefix="manila_driver_test_")
        cls.wal_path = os.path.join(cls.temp_dir, "mds_wal.log")

        # 3. Định vị nhị phân
        repo_root = os.path.abspath(os.path.join(_CUR_DIR, "../../.."))
        cls.mds_bin = os.path.join(repo_root, "target/debug/ruststorfs-mds")
        cls.rstcli_bin = os.path.join(repo_root, "target/debug/rstcli")

        if not os.path.exists(cls.mds_bin) or not os.path.exists(cls.rstcli_bin):
            raise unittest.SkipTest("Binary ruststorfs-mds hoặc rstcli chưa được build.")

        # 4. Khởi chạy MDS daemon
        env = os.environ.copy()
        env["RUSTSTORFS_MDS_WAL_PATH"] = cls.wal_path
        env["RUSTSTORFS_MDS_LISTEN_ADDR"] = cls.mds_addr

        cls.mds_proc = subprocess.Popen(
            [cls.mds_bin],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Chờ socket sẵn sàng
        start_time = time.time()
        ready = False
        while time.time() - start_time < 5.0:
            try:
                with socket.create_connection(("127.0.0.1", cls.mds_port), timeout=0.2):
                    ready = True
                    break
            except (ConnectionRefusedError, OSError):
                time.sleep(0.05)

        if not ready:
            cls.tearDownClass()
            raise RuntimeError(f"MDS daemon không khởi động kịp thời tại {cls.mds_addr}")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "mds_proc") and cls.mds_proc:
            try:
                cls.mds_proc.terminate()
                cls.mds_proc.wait(timeout=1.0)
            except Exception:
                try:
                    cls.mds_proc.kill()
                except Exception:
                    pass
        if hasattr(cls, "temp_dir") and os.path.exists(cls.temp_dir):
            shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def test_live_full_share_and_ticket_lifecycle(self):
        """Kiểm tra toàn bộ quy trình OpenStack Manila trên cụm MDS thật kết hợp Keystone Multi-Tenancy."""
        conf = MockConfiguration(
            ruststorfs_mds_addr=self.mds_addr,
            ruststorfs_rstcli_path=self.rstcli_bin,
            ruststorfs_default_pool_id=1,
            ruststorfs_ticket_ttl=3600,
        )
        driver = RuststorFSDriver(configuration=conf)
        driver.do_setup(context=None)
        driver.check_for_setup_error()

        # 1. Tạo Share với Keystone Project ID
        share_id = "550e8400-e29b-41d4-a716-446655440000"
        project_id_1 = "proj-keystone-ai-01"
        share = {
            "id": share_id,
            "project_id": project_id_1,
            "name": "live-share-01",
            "size": 20,
        }
        exports = driver.create_share(context=None, share=share)
        self.assertEqual(len(exports), 1)
        subvol_id = int(exports[0]["metadata"]["subvol_id"])
        self.assertGreater(subvol_id, 0)
        self.assertEqual(exports[0]["path"], f"rstfs://{self.mds_addr}/{subvol_id}")

        tenant_id = int(exports[0]["metadata"]["tenant_id"])
        vol_id = int(exports[0]["metadata"]["vol_id"])
        self.assertGreater(tenant_id, 0)
        self.assertGreater(vol_id, 0)
        self.assertEqual(exports[0]["metadata"]["project_id"], project_id_1)

        # Xác thực Tenant và Volume đã được tự động khởi tạo trong ruststorfs
        tenant_info = driver.helper.get_tenant(project_id_1)
        self.assertIsNotNone(tenant_info)
        self.assertEqual(tenant_info.get("tenant_id"), tenant_id)
        self.assertEqual(tenant_info.get("status"), 1)  # Active = 1
        vol_info = driver.helper.get_volume(vol_id)
        self.assertIsNotNone(vol_info)
        self.assertEqual(vol_info.get("tenant_id"), tenant_id)

        # 2. Mở rộng Share (Extend)
        driver.extend_share(share, new_size=40)
        subvol_info = driver.helper.get_subvolume(subvol_id)
        self.assertIsNotNone(subvol_info)
        self.assertEqual(subvol_info["quota_bytes"], 40 * 1024 * 1024 * 1024)

        # 3. Thu nhỏ Share (Shrink) an toàn
        driver.shrink_share(share, new_size=30)
        subvol_info = driver.helper.get_subvolume(subvol_id)
        self.assertIsNotNone(subvol_info)
        self.assertEqual(subvol_info["quota_bytes"], 30 * 1024 * 1024 * 1024)

        # 4. Phân quyền truy cập qua Opaque Ticket (IP-Anchored cho 127.0.0.1)
        client_ip = "127.0.0.1"
        access_rule = {
            "id": "access-rule-01",
            "access_type": "ip",
            "access_to": client_ip,
            "access_level": "rw",
        }

        # 4a. Kiểm tra cưỡng chế Multi-Tenancy: Khi Tenant bị đình chỉ (Suspended), cấm cấp vé
        driver.helper.suspend_tenant(tenant_id)
        with self.assertRaises(exception.InvalidShareAccess):
            driver.allow_access(context=None, share=share, access=access_rule)

        # 4b. Khôi phục Tenant hoạt động bình thường (Resume) -> Cấp vé thành công
        driver.helper.resume_tenant(tenant_id)
        ticket_b64 = driver.allow_access(context=None, share=share, access=access_rule)
        self.assertTrue(len(ticket_b64) > 50, "Ticket Base64 phải có độ dài mã hóa an toàn")

        # 5. Kiểm tra tính hợp lệ của vé khớp IP qua rstcli mount-ticket -> Thành công
        mount_res = driver.helper._exec_rstcli([
            "subvolume", "mount-ticket", "--ticket", ticket_b64
        ])
        self.assertEqual(mount_res.get("status"), 0)
        self.assertEqual(mount_res.get("subvol_id"), subvol_id)

        # 5b. Kiểm tra Anti-Spoofing: Cấp vé cho IP khác (198.51.100.100) -> Thử mount từ 127.0.0.1 bị từ chối
        foreign_access_rule = {
            "id": "access-rule-foreign",
            "access_type": "ip",
            "access_to": "198.51.100.100",
            "access_level": "ro",
        }
        foreign_ticket = driver.allow_access(context=None, share=share, access=foreign_access_rule)
        mount_foreign_res = driver.helper._exec_rstcli([
            "subvolume", "mount-ticket", "--ticket", foreign_ticket
        ])
        self.assertNotEqual(mount_foreign_res.get("status"), 0, "Vé khác IP phải bị từ chối")

        # 6. Tạo Snapshot Copy-on-Write
        snap_id = "11223344-5566-7788-99aa-bbccddeeff00"
        snapshot = {
            "id": snap_id,
            "share_id": share_id,
        }
        snap_res = driver.create_snapshot(context=None, snapshot=snapshot)
        self.assertIn("snap:", snap_res["provider_location"])

        # 7. Tạo Writable Clone Share từ Snapshot (cùng Keystone Project)
        clone_share_id = "77777777-6666-5555-4444-333333333333"
        clone_share = {
            "id": clone_share_id,
            "project_id": project_id_1,
            "size": 30,
        }
        clone_exports = driver.create_share_from_snapshot(
            context=None, share=clone_share, snapshot=snapshot
        )
        self.assertEqual(len(clone_exports), 1)
        clone_subvol_id = int(clone_exports[0]["metadata"]["subvol_id"])
        self.assertNotEqual(clone_subvol_id, subvol_id)
        self.assertEqual(clone_exports[0]["metadata"]["tenant_id"], str(tenant_id))
        self.assertEqual(clone_exports[0]["metadata"]["vol_id"], str(vol_id))

        # 7b. Kiểm tra cô lập Multi-Tenancy với Project Keystone thứ hai
        project_id_2 = "proj-keystone-web-02"
        share_2 = {
            "id": "88888888-9999-aaaa-bbbb-cccccccccccc",
            "project_id": project_id_2,
            "name": "live-share-02",
            "size": 10,
        }
        exports_2 = driver.create_share(context=None, share=share_2)
        tenant_id_2 = int(exports_2[0]["metadata"]["tenant_id"])
        vol_id_2 = int(exports_2[0]["metadata"]["vol_id"])
        self.assertNotEqual(tenant_id_2, tenant_id)
        self.assertNotEqual(vol_id_2, vol_id)
        self.assertEqual(exports_2[0]["metadata"]["project_id"], project_id_2)

        # 8. Thu hồi quyền truy cập của IP (deny_access)
        driver.deny_access(context=None, share=share, access=access_rule)

        # Kiểm tra vé 127.0.0.1 lập tức bị từ chối truy cập sau khi revoke (Access Denied)
        mount_rejected = driver.helper._exec_rstcli([
            "subvolume", "mount-ticket", "--ticket", ticket_b64
        ])
        self.assertNotEqual(mount_rejected.get("status"), 0, "Vé cũ sau khi revoke phải bị từ chối")

        # 9. Dọn dẹp: Xóa Snapshot & Xóa các Shares
        driver.delete_snapshot(context=None, snapshot=snapshot)
        driver.delete_share(context=None, share=share)
        driver.delete_share(context=None, share=clone_share)
        driver.delete_share(context=None, share=share_2)

        # Xác nhận Subvolume không còn tồn tại
        self.assertIsNone(driver.helper.get_subvolume(subvol_id))
        self.assertIsNone(driver.helper.get_subvolume(clone_subvol_id))


if __name__ == "__main__":
    unittest.main()
