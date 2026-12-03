"""LinkScan – model training and evaluation pipeline (Section 4 of the project report).

Pipeline: load dataset -> clean/deduplicate -> extract features -> stratified 80/20 split ->
train Logistic Regression, Random Forest and Gradient Boosting (XGBoost if installed) ->
evaluate (accuracy, precision, recall, F1, ROC-AUC, confusion matrix, prediction time) ->
5-fold cross-validation of the best model -> export the best model with joblib.

Usage
  python train_model.py                              # real data if malicious_phish.csv is in this folder, else synthetic
  python train_model.py --data path/to/malicious_phish.csv
  python train_model.py --synthetic                  # force the offline synthetic stand-in dataset
Kaggle "Malicious URLs dataset" columns: url, type (benign | defacement | phishing | malware).
Defacement, phishing and malware are merged into one "malicious" class.
"""
import argparse
import json
import os
import time
import warnings
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score, roc_curve)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

import features
import synthetic_data

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = HERE                                         # model, metrics and charts are written next to the code
DEFAULT_CSV = os.path.join(HERE, 'malicious_phish.csv')
SEED = 42
warnings.filterwarnings('ignore')


def load_dataset(csv_path, synthetic, max_rows):
    """Return (list of (url, label) pairs, source name). label 1 = malicious."""
    if csv_path and os.path.exists(csv_path) and not synthetic:
        import pandas as pd                                  # pandas is only needed for the real CSV (requirements-train.txt)
        df = pd.read_csv(csv_path)
        df.columns = [c.lower().strip() for c in df.columns]
        label_col = 'type' if 'type' in df.columns else 'label'
        df = df[['url', label_col]].dropna()
        labels = (df[label_col].astype(str).str.lower().str.strip() != 'benign').astype(int) if label_col == 'type' else df[label_col].astype(int)
        rows, source = list(zip(df['url'].astype(str), labels)), f'dataset:{os.path.basename(csv_path)}'
    else:
        rows, source = synthetic_data.generate(), 'synthetic'
    before, seen, pairs = len(rows), set(), []
    for url, label in rows:                                  # remove exact duplicate URLs, keeping the first
        if url not in seen:
            seen.add(url)
            pairs.append((url, int(label)))
    if max_rows and len(pairs) > max_rows:                   # keep the class balance when sub-sampling
        rng, keep = np.random.RandomState(SEED), []
        for cls in (0, 1):
            group = [p for p in pairs if p[1] == cls]
            take = int(max_rows * len(group) / len(pairs))
            keep += [group[k] for k in rng.choice(len(group), size=take, replace=False)]
        pairs = keep
    print(f'[data] {source}: {before} rows, {len(pairs)} after de-duplication/sampling')
    return pairs, source


def build_matrix(pairs):
    X, y, urls, bad = [], [], [], 0
    for url, label in pairs:
        try:
            X.append(features.vector_from_url(str(url)))
            y.append(label)
            urls.append(str(url))
        except Exception:                                       # malformed rows are dropped (error-tolerant parsing)
            bad += 1
    print(f'[features] {len(X)} usable rows, {bad} malformed rows dropped')
    return np.array(X, dtype=float), np.array(y), urls


def candidates():
    models = {
        'Logistic Regression': make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000, class_weight='balanced')),
        # depth and leaf size are limited so the saved model stays a few MB: small enough for GitHub and a 512 MB server
        'Random Forest': RandomForestClassifier(n_estimators=120, max_depth=16, min_samples_leaf=3, class_weight='balanced_subsample', n_jobs=-1, random_state=SEED),
    }
    try:
        from xgboost import XGBClassifier
        models['Gradient Boosting (XGBoost)'] = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, eval_metric='logloss', random_state=SEED)
    except ImportError:
        models['Gradient Boosting (scikit-learn)'] = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.08, max_depth=5, l2_regularization=1.0, min_samples_leaf=40, class_weight='balanced', random_state=SEED)
    return models


def evaluate(model, X_test, y_test, urls_sample):
    proba = model.predict_proba(X_test)[:, 1]
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, pred).ravel()
    t0 = time.perf_counter()
    for u in urls_sample:                                       # end-to-end time per URL: feature extraction + prediction
        model.predict_proba(np.array([features.vector_from_url(u)], dtype=float))
    ms = (time.perf_counter() - t0) / len(urls_sample) * 1000
    thresholds = {str(t): {'precision': round(precision_score(y_test, proba >= t, zero_division=0), 4),
                           'recall': round(recall_score(y_test, proba >= t), 4)} for t in (0.3, 0.5, 0.7)}
    return {'accuracy': round(accuracy_score(y_test, pred), 4), 'precision': round(precision_score(y_test, pred), 4),
            'recall': round(recall_score(y_test, pred), 4), 'f1': round(f1_score(y_test, pred), 4),
            'roc_auc': round(roc_auc_score(y_test, proba), 4), 'confusion_matrix': {'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp)},
            'prediction_ms_per_url': round(ms, 3), 'thresholds': thresholds}, proba


DARK = {'figure.facecolor': '#150a22', 'axes.facecolor': '#150a22', 'savefig.facecolor': '#150a22', 'text.color': '#f7eefe',
        'axes.labelcolor': '#f7eefe', 'axes.edgecolor': '#4a2f66', 'xtick.color': '#cdb9dc', 'ytick.color': '#cdb9dc',
        'axes.prop_cycle': __import__('cycler').cycler(color=['#e455ff', '#a23bff', '#ff4d9d', '#22c55e']),
        'legend.facecolor': '#1e0f30', 'legend.edgecolor': '#4a2f66'}


def make_charts(results, probas, y_test, best, model, out_dir=None, dark=False):
    """Draw the four evaluation charts. Light versions go into the report, dark versions onto the website."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    out_dir = out_dir or MODEL_DIR
    with plt.rc_context(DARK if dark else {}):
        _draw_charts(plt, results, probas, y_test, best, model, out_dir, dark)


def _draw_charts(plt, results, probas, y_test, best, model, MODEL_DIR, dark):
    names = list(results)
    fig, ax = plt.subplots(figsize=(7, 4))
    x = np.arange(len(names))
    for i, m in enumerate(['accuracy', 'precision', 'recall', 'f1']):
        ax.bar(x + i * .2, [results[n][m] for n in names], .2, label=m)
    ax.set_xticks(x + .3); ax.set_xticklabels([n.replace(' (', '\n(') for n in names], fontsize=8)
    ax.set_ylim(0.5, 1.02); ax.legend(ncol=4, fontsize=8); ax.set_title('Model comparison (test set)')
    fig.tight_layout(); fig.savefig(os.path.join(MODEL_DIR, 'model_comparison.png'), dpi=130); plt.close(fig)
    fig, ax = plt.subplots(figsize=(5, 4))
    for n in names:
        fpr, tpr, _ = roc_curve(y_test, probas[n]); ax.plot(fpr, tpr, label=f'{n} (AUC {results[n]["roc_auc"]})')
    ax.plot([0, 1], [0, 1], '--', color='#b3a0c4' if dark else 'k', lw=.8); ax.set_xlabel('False positive rate'); ax.set_ylabel('True positive rate'); ax.legend(fontsize=7); ax.set_title('ROC curves')
    fig.tight_layout(); fig.savefig(os.path.join(MODEL_DIR, 'roc_curves.png'), dpi=130); plt.close(fig)
    cm = results[best]['confusion_matrix']
    fig, ax = plt.subplots(figsize=(4, 3.6))
    ax.imshow([[cm['tn'], cm['fp']], [cm['fn'], cm['tp']]], cmap='Purples')
    for (i, j), v in {(0, 0): cm['tn'], (0, 1): cm['fp'], (1, 0): cm['fn'], (1, 1): cm['tp']}.items():
        ax.text(j, i, v, ha='center', va='center', fontsize=12, color='white' if v > (cm['tn'] + cm['tp']) / 4 else '#150a22')
    ax.set_xticks([0, 1]); ax.set_xticklabels(['Benign', 'Malicious']); ax.set_yticks([0, 1]); ax.set_yticklabels(['Benign', 'Malicious'])
    ax.set_xlabel('Predicted'); ax.set_ylabel('Actual'); ax.set_title(f'Confusion matrix – {best}', fontsize=9)
    fig.tight_layout(); fig.savefig(os.path.join(MODEL_DIR, 'confusion_matrix.png'), dpi=130); plt.close(fig)
    imp = getattr(model, 'feature_importances_', None)
    if imp is not None:
        order = np.argsort(imp)[-12:]
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.barh([features.FEATURE_NAMES[i] for i in order], imp[order], color='#a23bff'); ax.set_title(f'Top feature importances – {best}', fontsize=10)
        fig.tight_layout(); fig.savefig(os.path.join(MODEL_DIR, 'feature_importance.png'), dpi=130); plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--data', default=DEFAULT_CSV)
    ap.add_argument('--synthetic', action='store_true')
    ap.add_argument('--max-rows', type=int, default=200000, help='cap rows for speed on large datasets (0 = use all)')
    ap.add_argument('--no-charts', action='store_true', help='skip the PNG charts (used by the server build)')
    args = ap.parse_args()
    os.makedirs(MODEL_DIR, exist_ok=True)
    pairs, source = load_dataset(args.data, args.synthetic, args.max_rows)
    X, y, urls = build_matrix(pairs)
    X_tr, X_te, y_tr, y_te, _, u_te = train_test_split(X, y, urls, test_size=0.2, stratify=y, random_state=SEED)
    print(f'[split] train {len(X_tr)} / test {len(X_te)}  (malicious share {y.mean():.1%})')
    sample = list(np.random.RandomState(SEED).choice(u_te, size=min(500, len(u_te)), replace=False))
    results, probas, fitted = {}, {}, {}
    for name, model in candidates().items():
        t0 = time.time()
        model.fit(X_tr, y_tr)
        results[name], probas[name] = evaluate(model, X_te, y_te, sample)
        results[name]['train_seconds'] = round(time.time() - t0, 1)
        fitted[name] = model
        r = results[name]
        print(f'[train] {name:34s} acc {r["accuracy"]}  P {r["precision"]}  R {r["recall"]}  F1 {r["f1"]}  AUC {r["roc_auc"]}')
    best = max(results, key=lambda n: results[n]['f1'])                 # model selection by F1-score on the held-out test set
    model = fitted[best]
    if hasattr(model, 'set_params') and 'n_jobs' in model.get_params():
        model.set_params(n_jobs=1)                                       # single-URL predictions are faster without worker processes
    cv_n = min(len(X_tr), 20000)
    cv = cross_val_score(model, X_tr[:cv_n], y_tr[:cv_n], cv=StratifiedKFold(5, shuffle=True, random_state=SEED), scoring='f1')
    print(f'[cv] 5-fold F1 of {best}: {cv.mean():.4f} +/- {cv.std():.4f}')
    if not args.no_charts:
        make_charts(results, probas, y_te, best, model)
        site_img = os.path.join(HERE, '..', 'frontend', 'assets', 'img')
        if os.path.isdir(site_img):                          # dark-theme copies shown on the website
            make_charts(results, probas, y_te, best, model, out_dir=site_img, dark=True)
    meta = {'best_model': best, 'trained_on': 'synthetic' if source == 'synthetic' else 'dataset', 'data_source': source,
            'rows_used': int(len(X)), 'train_rows': int(len(X_tr)), 'test_rows': int(len(X_te)), 'malicious_share': round(float(y.mean()), 3),
            'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds'), 'cv_f1_mean': round(float(cv.mean()), 4), 'cv_f1_std': round(float(cv.std()), 4),
            'results': results, 'feature_names': features.FEATURE_NAMES}
    if source == 'synthetic':
        meta['warning'] = ('Trained on SYNTHETIC demonstration data. These metrics describe how well the model learns the generator patterns, '
                           'not real-world accuracy. Retrain with the Kaggle malicious_phish.csv for real results.')
    joblib.dump({'model': model, 'name': best, 'feature_names': features.FEATURE_NAMES, 'meta': meta}, os.path.join(MODEL_DIR, 'linkscan_model.joblib'), compress=3)
    with open(os.path.join(MODEL_DIR, 'metrics.json'), 'w') as fh:
        json.dump(meta, fh, indent=2)
    print(f'[done] best model: {best}  ->  linkscan_model.joblib')


if __name__ == '__main__':
    main()
