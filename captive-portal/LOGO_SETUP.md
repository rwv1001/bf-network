# Portal logo

The logo shown at the top of every portal and admin page is in the repository:

```
captive-portal/app/static/laudare-2827310_960_720.png
```

It is referenced from `captive-portal/app/templates/base.html`. The favicon is
`captive-portal/app/static/favicon.ico`.

## Changing it

- **Same file name:** overwrite the PNG. `app/` is bind-mounted into the web
  container, so the new image is served straight away; reload the page without
  the browser cache.
- **Different file name:** put the file in `captive-portal/app/static/`, change
  the `filename=` in the `<img>` tag in `base.html`, then

  ```bash
  docker compose restart web
  ```

The page still works without the image; only the logo is missing.
