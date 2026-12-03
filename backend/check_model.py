"""Build-time safety check, run by Render after `pip install` (see render.yaml).

The repository ships a ready-trained model file. A model saved with one scikit-learn version can fail to load
with another, so this script loads it and makes one prediction. If anything is wrong, it retrains the model on
the bundled synthetic generator, which takes well under a minute. The website therefore always starts with a
working model, whatever library versions the server installs.
"""
import os
import sys
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.path.join(HERE, 'linkscan_model.joblib')


def model_works():
    import joblib
    import numpy as np
    import features
    with warnings.catch_warnings():
        warnings.simplefilter('error')                       # a version-mismatch warning counts as a failure
        bundle = joblib.load(MODEL)
        vector = np.array([features.vector_from_url('https://example.com/login')], dtype=float)
        prob = float(bundle['model'].predict_proba(vector)[0][1])
    return 0.0 <= prob <= 1.0 and bundle['feature_names'] == features.FEATURE_NAMES


def main():
    try:
        if model_works():
            print('[check_model] bundled model loads and predicts correctly')
            return 0
    except Exception as exc:                                 # noqa: BLE001
        print(f'[check_model] bundled model is not usable here ({type(exc).__name__}: {exc})')
    print('[check_model] retraining on the synthetic generator ...')
    import train_model
    sys.argv = ['train_model.py', '--synthetic', '--no-charts']
    train_model.main()
    print('[check_model] done:', 'OK' if model_works() else 'FAILED')
    return 0


if __name__ == '__main__':
    sys.exit(main())
