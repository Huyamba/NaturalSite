# Olympiad Curriculum Hub

A local-first curriculum and study tracker for olympiad students and teachers.

## Features

- Student registration and login; bcrypt password storage; httpOnly, same-site sessions
- Admin/teacher curriculum management
- Subjects, units, topics, Markdown reader, PDF/DOCX/Markdown attachments
- CSV/JSON bulk imports
- Studied progress, per-topic personal notes, missed-lesson priorities
- Dashboard progress, topic search and studied filters
- Responsive mobile layout, dark mode, keyboard-friendly controls
- Login rate limiting, CSRF protection, role checks and account deletion

## Requirements

- Windows, macOS, or Linux
- Node.js 18 or newer
- npm

## Setup

```powershell
cd c:\Users\user\Documents\NaturalSite
npm install
Copy-Item .env.example .env
npm start
```

Open http://localhost:3000.

No external database setup is required. The SQLite database is created automatically in `data.sqlite`, and migrations run on startup.

## Deploying on Railway

Railpack is configured to use Node.js 22 through `.node-version` and the `engines.node` setting in `package.json`. To explicitly set the build variable, open your Railway project, select the service, go to **Variables**, add `RAILPACK_NODE_VERSION` with value `22`, then redeploy. Railway service variables are managed in Railway and are not changed by committing this repository.

For another port or session secret:

```text
PORT=3000
SESSION_SECRET=use-a-long-random-secret
DB_PATH=./data.sqlite
```

## Accounts

A seeded administrator is created on first startup:

- Email: `admin@school.local`
- Password: `Admin123!`

Change this password in a production deployment. Student accounts can be created through the Register tab.

## Admin uploads

Log in as the admin, open **Admin**, then:

1. Add or manage subjects and units.
2. Add a topic and enter Markdown in the editor.
3. Optionally attach a PDF, DOCX, or Markdown file.
4. PDFs are shown inline in the topic reader. DOCX files are made available as downloads.
5. Uploading a Markdown file also imports its text as topic content.

### Bulk import

Use Admin > Import File. JSON must be an array. Example:

```json
[
  {
    "subject": "Mathematics",
    "unit": "Number Theory",
    "title": "Diophantine Equations",
    "content": "# Diophantine Equations\n\nStudy integer solutions.",
    "topic_order": 4
  }
]
```

CSV example:

```csv
subject,unit,title,content,topic_order
Mathematics,Number Theory,Diophantine Equations,Study integer solutions.,4
```

Supported JSON keys include `subject`/`subject_title`, `unit`/`unit_title`, `title`/`topic`, and `content`/`content_markdown`.

## Security and privacy

Progress, notes and missed flags are stored under the signed-in user ID. Curriculum changes require the admin role. Each mutating API call requires the page CSRF token. Users can delete their account and personal data from the account menu.

## Project layout

```text
public/                 Browser HTML, CSS and JavaScript
migrations/             SQLite schema migration
uploads/                Uploaded attachments
server.js               Express API and application server
data.sqlite             Created automatically at startup
.env.example            Environment configuration template
```

## Publishing to GitHub

Do not commit `.env`, `data.sqlite`, `node_modules/`, `.node22/`, or files inside `uploads/`. The repository ignores these paths automatically.

After changing dependencies, run `npm install` so `package-lock.json` is generated and committed. If Git reports HTTP 408 during `git push`, retry with HTTP/1.1:

```powershell
git config http.version HTTP/1.1
git config http.postBuffer 524288000
git push -u origin main --progress
```
