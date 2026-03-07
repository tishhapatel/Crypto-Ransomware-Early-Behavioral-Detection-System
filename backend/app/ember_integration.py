import os
import sys
import shutil
from pathlib import Path
from typing import Optional, Tuple
import numpy as np
import joblib
from loguru import logger

_EMBER_MODEL = None
_EXTRACTOR = None
_INITIALIZED = False

def _default_base_dir() -> Path:
    env = os.getenv("EMBER_BASE_DIR")
    if env and os.path.exists(env):
        return Path(env)
    return Path(r"C:\Users\SAHIL\Downloads\datset1")

def _ensure_thrember_on_path(base_dir: Path) -> None:
    # Prefer vendored copy if present
    vendor_dir = Path(__file__).resolve().parent / "vendor"
    if vendor_dir.exists():
        vp = str(vendor_dir)
        if vp not in sys.path:
            sys.path.insert(0, vp)
    # Fallback to external path
    ember_src = base_dir / "EMBER2024" / "src"
    if ember_src.exists():
        p = str(ember_src)
        if p not in sys.path:
            sys.path.insert(0, p)

def _maybe_vendor_thrember(base_dir: Path) -> None:
    """Copy thrember package into app/vendor if not already present."""
    vendor_dir = Path(__file__).resolve().parent / "vendor"
    dst_pkg = vendor_dir / "thrember"
    if dst_pkg.exists():
        return
    src_pkg = base_dir / "EMBER2024" / "src" / "thrember"
    if src_pkg.exists():
        vendor_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src_pkg, dst_pkg, dirs_exist_ok=True)

def _try_init() -> None:
    global _INITIALIZED, _EXTRACTOR, _EMBER_MODEL
    if _INITIALIZED:
        return
    base_dir = _default_base_dir()
    try:
        _maybe_vendor_thrember(base_dir)
        _ensure_thrember_on_path(base_dir)
        try:
            from thrember.features import PEFeatureExtractor  # type: ignore
        except Exception:
            _maybe_vendor_thrember(base_dir)
            _ensure_thrember_on_path(base_dir)
            from thrember.features import PEFeatureExtractor  # type: ignore
        _EXTRACTOR = PEFeatureExtractor()  # type: ignore
        logger.info("EMBER PEFeatureExtractor loaded successfully")
    except Exception as e:
        logger.warning(f"EMBER PEFeatureExtractor unavailable: {e}")
        _EXTRACTOR = None
    # Prefer local project model if available; else copy from base_dir
    project_models = Path(__file__).resolve().parents[1] / "models"
    project_models.mkdir(parents=True, exist_ok=True)
    local_model = project_models / "lgbm_malware_model.pkl"
    model_path = base_dir / "lgbm_malware_model.pkl"
    if not local_model.exists() and model_path.exists():
        try:
            shutil.copyfile(model_path, local_model)
        except Exception:
            pass
    try:
        load_from = local_model if local_model.exists() else model_path
        if load_from.exists():
            _EMBER_MODEL = joblib.load(str(load_from))
            logger.info(f"EMBER LightGBM model loaded from {load_from}")
        else:
            logger.warning(f"EMBER model not found at {local_model} or {model_path}")
    except Exception as e:
        logger.error(f"Failed to load EMBER model: {e}")
        _EMBER_MODEL = None
    _INITIALIZED = True

def available() -> bool:
    _try_init()
    return _EXTRACTOR is not None and _EMBER_MODEL is not None

def reload(base_dir: str | None = None) -> bool:
    global _INITIALIZED, _EMBER_MODEL, _EXTRACTOR
    _INITIALIZED = False
    if base_dir:
        os.environ["EMBER_BASE_DIR"] = base_dir
    _try_init()
    return available()

def score_file(path: str) -> Tuple[bool, Optional[float], dict]:
    _try_init()
    if _EXTRACTOR is None or _EMBER_MODEL is None:
        return False, None, {"reason": "unavailable"}
    fp = Path(path)
    if not fp.exists() or not fp.is_file():
        return False, None, {"reason": "file_not_found"}
    try:
        bytez = fp.read_bytes()
        vec = _EXTRACTOR.feature_vector(bytez)
        arr = np.array([vec], dtype=np.float32)
        prob = None
        try:
            proba = _EMBER_MODEL.predict_proba(arr)
            prob = float(proba[0][1])
        except Exception:
            try:
                pred = _EMBER_MODEL.predict(arr)
                val = float(pred[0])
                prob = max(0.0, min(val, 1.0))
            except Exception:
                return False, None, {"reason": "predict_failed"}
        return True, prob, {"path": str(fp)}
    except Exception:
        return False, None, {"reason": "exception"}
