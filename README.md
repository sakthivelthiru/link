# Link Assurance

A static, privacy-first link checker. It inspects URL patterns in the browser, never opens the destination, and does not upload or save links.

## What it does

- Checks common warning signs such as HTTP connections, disguised or encoded hostnames, raw IP addresses, shortened links, unusual ports, and executable downloads.
- Explains the domain, connection, port, path, and any detected warning signs.
- Scans up to ten pasted links in one batch.

The checker does not query a live threat-intelligence database and cannot prove that a link is safe. A low-risk result means only that no configured URL warning signs were detected. Scanned-image PDFs are not relevant to this tool; links remain unvisited.

## Images

The fixed background and hero use locally stored 3840-pixel-wide Unsplash photographs, so they load with the site rather than relying on a live image API:

- `assets/security-background.jpg` — [source photo](https://images.unsplash.com/photo-1550751827-4bd374c3f58b)
- `assets/security-hero.jpg` — [source photo](https://images.unsplash.com/photo-1563013544-824ae1b704d3)

The photos are used under the [Unsplash License](https://unsplash.com/license).

## Run and test

Open `index.html` in a browser, or host this folder as a static site. No API key, server, or dependency installation is required.

Run the analyzer tests with:

```sh
npm test
```

## Deploy

This site is static and can be deployed by dragging the `link-safety` folder into Netlify Drop, or by connecting its folder/repository to a static hosting provider. It does not need Netlify Functions.
