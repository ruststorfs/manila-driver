"""
# ruststorfs Python Package

Thư viện kết nối Python cho hệ thống tệp phân tán `ruststorfs`.
Cung cấp `RuststorFsClient` và `RuststorDataset` tích hợp trực tiếp với PyTorch DataLoader.
"""

from __future__ import annotations

import os
import sys
from typing import List, Optional, Sequence, Union

# Import native C-extension classes
_NATIVE_AVAILABLE = False
RuststorFsClient = None  # type: ignore
_NativeRuststorDataset = None  # type: ignore

try:
    import _ruststorfs as _native  # type: ignore
    RuststorFsClient = _native.RuststorFsClient
    _NativeRuststorDataset = _native.RuststorDataset
    _NATIVE_AVAILABLE = True
except ImportError:
    pass

if not _NATIVE_AVAILABLE:
    # Thử nạp thư viện C-extension được biên dịch từ Cargo
    try:
        import importlib.machinery
        import importlib.util

        pkg_dir = os.path.dirname(os.path.abspath(__file__))
        candidates = [
            os.path.join(pkg_dir, "../../../target/debug/libruststorfs.so"),
            os.path.join(pkg_dir, "../../../target/release/libruststorfs.so"),
            os.path.join(pkg_dir, "../../../target/debug/ruststorfs.so"),
            os.path.join(pkg_dir, "../../../target/release/ruststorfs.so"),
            os.path.join(pkg_dir, "_ruststorfs.so"),
        ]
        for so_path in candidates:
            if os.path.exists(so_path):
                loader = importlib.machinery.ExtensionFileLoader("ruststorfs", so_path)
                spec = importlib.util.spec_from_loader("ruststorfs", loader)
                if spec and spec.loader:
                    pkg_mod = sys.modules.get(__name__)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    if pkg_mod is not None:
                        sys.modules[__name__] = pkg_mod
                    RuststorFsClient = getattr(mod, "RuststorFsClient", None)
                    _NativeRuststorDataset = getattr(mod, "RuststorDataset", None)
                    if RuststorFsClient is not None:
                        _NATIVE_AVAILABLE = True
                        break
    except Exception:
        pass

# Tích hợp PyTorch Dataset nếu môi trường có cài đặt torch
try:
    import torch
    from torch.utils.data import Dataset as _TorchDataset
    _TORCH_AVAILABLE = True
except ImportError:
    _TORCH_AVAILABLE = False
    _TorchDataset = object  # Fallback base class


class RuststorDataset(_TorchDataset):
    """
    Lớp Dataset hiệu năng cao cho AI/ML Training trên `ruststorfs`.

    Tự động kế thừa `torch.utils.data.Dataset` nếu PyTorch có sẵn trong môi trường,
    cho phép truyền trực tiếp vào `torch.utils.data.DataLoader(dataset, batch_size=..., num_workers=...)`.

    Nhờ cơ chế giải phóng Python GIL trong Rust, các workers nạp dữ liệu song song
    với tốc độ cao mà không bị nghẽn thông lượng.
    """

    def __init__(
        self,
        client: RuststorFsClient,
        file_paths: Sequence[str],
        transform=None,
    ) -> None:
        """
        Khởi tạo Dataset từ client và danh sách file paths.
        """
        self._client = client
        self._paths = list(file_paths)
        self._transform = transform
        self._native = _NativeRuststorDataset(client, self._paths)

    def __len__(self) -> int:
        """Trả về số lượng mẫu trong dataset."""
        return len(self._native)

    def __getitem__(self, idx: int) -> bytes:
        """
        Nạp một mẫu dữ liệu tại chỉ số idx (dưới dạng bytes).
        Nếu có transform function, áp dụng transform trước khi trả về.
        """
        data = self._native[idx]
        if self._transform is not None:
            return self._transform(data)
        return data

    def get_batch(self, indices: Sequence[int]) -> List[bytes]:
        """
        Nạp nhanh một danh sách các mẫu dữ liệu song song từ Rust engine.
        """
        return self._native.get_batch(list(indices))

    @property
    def paths(self) -> List[str]:
        """Danh sách đường dẫn các tệp trong dataset."""
        return self._paths


# OpenStack Manila Driver & Client Helper
from ruststorfs.client_helper import RuststorClientHelper


def __getattr__(name: str):
    if name == "RuststorFSDriver":
        from manila.share.drivers.ruststorfs.driver import RuststorFSDriver
        return RuststorFSDriver
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")


__all__ = [
    "RuststorFsClient",
    "RuststorDataset",
    "RuststorClientHelper",
    "RuststorFSDriver",
    "_TORCH_AVAILABLE",
]

