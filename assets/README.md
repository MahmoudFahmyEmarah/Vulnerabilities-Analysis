# Company logo

Put the official logo file here as **`stc_logo.svg`** (or `stc_logo.png`, `stc_logo.jpg`, `stc_logo.webp`).
The dashboard then shows it

- on the sign-in page, over the sign-in form, and
- at the top of the sidebar on every page (and beside the page menu when the sidebar is closed).

Until a file is here, both places show the company name as text. The app never redraws the logo itself.

Notes

- Use the version of the logo made for a light background (the sign-in form and the sidebar are white / light
  purple). A wide, short image works best: it is shown about 50 px high on the sign-in page and about 32 px
  high in the sidebar.
- A file larger than 2 MB is ignored.
- Another file or name: set `app.logo` in `config.yaml` (a path from the project folder). The text shown
  without a file is `app.company`.
- On CML the file travels with the project: add it to the project's `assets/` folder there as well.
