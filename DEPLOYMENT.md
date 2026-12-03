# Deploying LinkScan with GitHub, Neon and Render

Everything here is done in a web browser. Nothing is installed on your computer. All three services have a free plan.

| Service | What it does for LinkScan | Free-plan limit to know |
|---|---|---|
| GitHub | stores the source code | files uploaded in the browser must be under 25 MB each, 100 files per upload |
| Neon | PostgreSQL database (scan statistics, contact messages) | 1 GB per project; the database pauses when idle and wakes in about a second |
| Render | runs the Flask application and serves the website | the service sleeps after 15 minutes without visitors and needs about a minute to wake; 750 free hours a month shared by all your free services |

## Step 1: put the code on GitHub

1. Sign in at github.com and create a **new public repository**, for example `LinkScan`. Do not add a README.
2. On the empty repository page click **uploading an existing file**.
3. Unzip the project on your computer. Drag `README.md`, `DEPLOYMENT.md` and `render.yaml` into the page and press **Commit changes**.
4. To upload a folder, open the address `https://github.com/YOUR-NAME/LinkScan/upload/main/backend`, drag in every file from the
   `backend` folder and commit. Repeat with `/upload/main/frontend`, `/upload/main/frontend/css`, `/upload/main/frontend/js` and
   `/upload/main/frontend/assets/img` (in Chrome you can also drag a whole folder; GitHub keeps the folder names).
5. Check that the repository shows `render.yaml` at the top level and the two folders `backend` and `frontend`.

## Step 2: create the database on Neon

1. Sign in at neon.tech (signing in with GitHub is easiest) and click **New Project**. Name it `linkscan` and note its region. This
   deployment uses **AWS US East 2 (Ohio)**, and `render.yaml` puts the Render service in Ohio too, so the two are close together.
   If you choose another Neon region, change `region:` in `render.yaml` to the nearest Render region.
2. When the project opens click **Connect**. Copy the connection string. It starts with `postgresql://` and ends with `sslmode=require`.
3. Treat this string like a password: it contains the database password. Never commit it to GitHub.

You do not create any tables. LinkScan creates `scans` and `messages` by itself the first time it starts.

## Step 3: run the website on Render

1. Sign in at render.com with GitHub and click **New -> Blueprint**.
2. Choose the `LinkScan` repository. Render reads `render.yaml` and shows one web service called `linkscan`.
3. Render asks for one value, `DATABASE_URL`. Paste the Neon connection string from Step 2.
4. Click **Deploy Blueprint**. The first build takes three to six minutes. The log ends with `Your service is live`.
5. Your site is at `https://linkscan.onrender.com` (Render adds a few letters if the name is taken).

Without a Blueprint, choose **New -> Web Service** and enter these values by hand:

| Setting | Value |
|---|---|
| Language | Python 3 |
| Build Command | `pip install -r backend/requirements.txt && python backend/check_model.py` |
| Start Command | `cd backend && gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 60` |
| Instance Type | Free |
| Environment variables | `DATABASE_URL` = Neon string, `PYTHON_VERSION` = `3.12.7` |

## Step 4: check that everything is connected

1. Open `https://YOUR-SITE.onrender.com/api/health`. It must show `"status":"ok"`, `"model_loaded":true` and
   `"database":"PostgreSQL (Neon)"`. If it says `SQLite (local file)`, the `DATABASE_URL` variable is missing or misspelled.
2. Open the Scanner page and scan a link. The badge at the top must say **LIVE API**.
3. Open the Dashboard. The card "All visitors, from the server database" shows the totals stored in Neon.
4. In Neon open **Tables**. You will see the `scans` table filling up, and `messages` after you use the contact form.

## Updating the site later

Edit or upload a file on GitHub and commit. Render notices the commit and redeploys in a few minutes. The data in Neon is not touched.

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| First visit takes about a minute | The free service was asleep. This is normal; later visits are instant. The scanner answers from the browser engine meanwhile. |
| Scanner badge says DEMO MODE | The server has not answered yet. Wait a minute and reload the page. |
| `/api/health` shows `"database_ready":false` | The connection string is wrong. Copy it again from Neon, update `DATABASE_URL` in Render -> Environment, save. |
| Build fails at `pip install` | Check that `PYTHON_VERSION` is `3.12.7` and that `backend/requirements.txt` was uploaded. |
| Build log says the model was retrained | Harmless. `check_model.py` rebuilt the model because the library version on the server differs from the one it was saved with. |
| Page looks unstyled | A file in `frontend/css` or `frontend/js` is missing from GitHub. Upload it again. |
