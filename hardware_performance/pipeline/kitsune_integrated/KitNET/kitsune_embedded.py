import numpy as np
from KitNET import KitNET

_model = None
_feature_view = None
_seen = 0
_fmgrace = 0
_adgrace = 0


def init_from_buffer(memoryview_obj, n_features, maxAE, FMgrace, ADgrace):
    global _model
    global _feature_view
    global _seen
    global _fmgrace
    global _adgrace

    _feature_view = np.frombuffer(
        memoryview_obj,
        dtype=np.float64,
        count=n_features
    )

    _seen = 0
    _fmgrace = FMgrace
    _adgrace = ADgrace

    # Adapt this line if your local KitNET constructor has slightly different names.
    _model = KitNET(
        n_features,
        maxAE,
        FMgrace,
        ADgrace
    )

    return True


def score_current():
    global _seen

    rmse = float(_model.process(_feature_view))

    _seen += 1

    return rmse


def seen():
    return _seen


def inference_ready():
    return _seen >= (_fmgrace + _adgrace)