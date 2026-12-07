# POS_Systems

Boba Bar POS with a static HTML/CSS/JavaScript frontend and a dependency-free Java backend. The Java server provides employee PIN authentication, Manager account and product availability controls, checkout, transaction storage, and sales reports.

## Project layout

```text
POS_Systems/
├── frontend/              # GitHub Pages site; styles and app JS are embedded in index.html
│   ├── index.html
│   └── config.js           # API origin for the static frontend
├── backend/
│   └── Server.java         # Includes the Json parser; no Json.java dependency
├── data/                   # Local-only database and sales log; excluded from Git
├── .github/workflows/      # GitHub Pages deployment workflow
└── README.md
```

There is no separate CSS or JavaScript source file at present. `frontend/index.html` contains both in `<style>` and `<script>` blocks. It loads only the small local `config.js` file; it has no required third-party frontend libraries or network assets.

## Run locally

Use JDK 17 or newer. Run these commands from the repository root so the backend can find `frontend/` and `data/`:

```sh
java backend/Server.java
```

Then open <http://localhost:8080>. For another port, pass it as the first argument, for example `java backend/Server.java 9090`.

The first time you start with an empty `data/pos_database.json`, set a private Manager PIN in the environment. Do not put it in source files or commit it.

PowerShell:

```powershell
$env:POS_INITIAL_ADMIN_PIN = "choose-a-private-4-to-12-digit-pin"
java backend/Server.java
```

macOS/Linux:

```sh
export POS_INITIAL_ADMIN_PIN="choose-a-private-4-to-12-digit-pin"
java backend/Server.java
```

The PIN is used only when there are no employee accounts in the database. Existing account records are left as-is. Managers can create other employee accounts in the app. Back up the local `data/` directory securely; it contains employee credential hashes and sales information.

## GitHub Pages frontend

GitHub Pages serves static files only. It cannot run `Server.java`, authenticate employees, save sales, or provide reports by itself. The included workflow publishes only `frontend/`, so the database and backend are not deployed to Pages.

1. Push this project to the `POS_Systems` repository on the `main` branch.
2. In repository **Settings → Pages**, select **GitHub Actions** as the build and deployment source.
3. Deploy the Java backend separately on a Java host that supports JDK 17+, HTTPS, and persistent writable storage. Run `java backend/Server.java` from the repository root (or configure the host's working directory accordingly).
4. Set `POS_ALLOWED_ORIGIN` on the backend to the exact Pages origin, such as `https://YOUR-ACCOUNT.github.io`. Do not include a path or trailing slash. This enables the API's CORS checks for that frontend.
5. Set `window.POS_API_BASE_URL` in `frontend/config.js` to the backend's HTTPS origin, with no trailing slash, then push the change. Example format: `https://your-pos-api.example.com`.

The frontend and backend must both use HTTPS in deployment. Keep the backend's `data/` directory on persistent storage. Do not deploy the local data files or publish employee PINs.

## Private runtime files and GitHub safety

The backend reads and writes `data/pos_database.json` and `data/sales_log.csv`. Both are ignored by `.gitignore`, along with Java `.class` files. The current local database and sales log are preserved in `data/` but should stay out of the GitHub repository. Before pushing, check `git status` and confirm these files are not staged or already tracked. If they were previously committed, remove them from Git tracking while keeping local copies, then rotate any credentials that may have been exposed.

The old compiled `.class` files were moved under `backend/legacy-classes/` for safekeeping; they are ignored because they can be stale and are not needed to run the source. No `Json.java` is missing: the `Json` parser is defined at the bottom of `backend/Server.java`.

## API

The Java backend provides `/api/login`, `/api/logout`, `/api/session`, `/api/menu`, `/api/employees`, `/api/checkout`, `/api/report`, and `/api/monthly-report`. Manager-only operations are checked by the backend. The browser holds its bearer token only for the current page session and asks for a PIN again after a refresh.
