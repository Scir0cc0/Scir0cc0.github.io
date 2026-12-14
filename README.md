# Scir0cc0 Security Notes

Source for my security writeup blog, built with GitHub Pages and the Jekyll `minima` theme.
GitHub builds and publishes the site on every push to `main`. There is nothing to install.

## Folder layout

| Path | What it holds |
|---|---|
| `_posts/` | Published writeups, named `YYYY-MM-DD-short-title.md` |
| `_drafts/` | Work in progress. Not published. |
| `_templates/writeup.md` | The template every writeup starts from |
| `scripts/check-redaction.sh` | Scans posts for anything that must not be published |
| `.github/workflows/redaction-check.yml` | Runs that scan on every push and pull request |
| `about.md`, `index.md`, `_config.yml` | Site pages and settings |

## Posting workflow (one writeup per finished lesson or room)

1. **Finish the lesson first.** Submit it to Roppers and keep the full answers in your private
   submission file and Obsidian note. The blog never gets the answers.
2. **Start a draft.** Copy `_templates/writeup.md` to `_drafts/short-title.md`.
3. **Write it as a defender.** Fill in each section: summary, attack chain with ATT&CK IDs,
   what a defender would see in the logs, fixes in priority order, takeaways.
   Use `<TARGET_IP>` and `<user>` placeholders in commands.
4. **Redact.** Check against the rules below, then run the scanner:
   `bash scripts/check-redaction.sh`
5. **Publish.** Move the file to `_posts/YYYY-MM-DD-short-title.md` and set the same date in
   the front matter. Commit and push to `main`.
6. **Check it went live.** The Actions tab shows the redaction check and the Pages build.
   The post appears at https://scir0cc0.github.io within a minute or two.
7. **Share it.** Post the link on LinkedIn with two or three sentences on the main defender
   takeaway. Log the post in the Obsidian "Portfolio Artifacts" note.

## Redaction rules

Never publish:

- Flags (`THM{...}`, `HTB{...}`, `flag{...}`) or room answers
- Passwords, passphrases or hashes you recovered
- Any IP address, including lab target IPs (use `<TARGET_IP>`)
- VPN configs (`.ovpn` files or their contents) or private keys
- Anything about the home lab: machine names, real IPs, VPN, DNS or tailnet services

When in doubt, leave it out.

To also catch your own specific secrets, list them one per line in a file named `.redact-local`
at the repo root. It is gitignored, so it stays on your machine, and the scanner checks it
when you run it locally.

## Preview locally (optional)

Not needed, since GitHub builds the site. If you want a local preview, install Ruby and the
`github-pages` gem, then run `bundle exec jekyll serve --drafts`.
