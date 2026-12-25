"""Dataset layer: loading, cleaning and preparing every dataset used by AEGIS.

All datasets end up in the same "prepared" format (see :mod:`aegis.datasets.base`)
so the training code can treat the lab HTTP dataset, the CIC flow datasets and
NSL-KDD the same way.
"""
from aegis.datasets.base import PREPARED_ROOT, PreparedDataset, list_prepared, load_prepared, save_prepared  # noqa: F401
