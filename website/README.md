# tokensink website

The marketing landing page and Fumadocs documentation site for tokensink: statically exported with
Next.js (App Router), Tailwind CSS 4, Fumadocs, and three.js.

## Develop

Requires Node.js 26 (see `.node-version`).

```sh
npm install
npm run dev       # http://localhost:3000
npm run check     # tsc, oxlint, oxfmt
npm run format    # format everything with oxfmt
npm run build     # static site in out/
npm run preview   # serve out/ locally
```

`out/` is plain HTML, CSS, JSON search index, and JS, so it can be hosted anywhere static files are
served.

## Layout

```
app/                App Router routes, fonts, site-wide metadata, robots.txt, sitemap.xml, social image
  globals.css       landing page stylesheet (Tailwind generated from landing files only)
  theme.css         shared design tokens used by both the landing page and docs
  not-found.tsx     branded 404 page
  api/search/       static Fumadocs Orama search index export
  docs/             Fumadocs docs layout, catch-all MDX route, and docs.css
content/docs/       MDX documentation source pages and meta.json navigation
components/         landing page sections and UI primitives
  Hero              white hero; pins its stage while the flush animation scrolls
  Film              dark section: pinned chapters over the globe film
  Faq               questions and answers (also published as FAQPage structured data)
  Accordion         collapsible rows, used by the traps and the FAQ
  Brand / Button    wordmark and button primitives
  DarkNav           persistent sticky nav (Docs + GitHub) shown across the dark section
  Footer / icons    footer and inline SVG marks
  ScrollGuide       in-page link glide and "scroll" hint
  SiteLink          links that work under the GitHub Pages base path
lib/
  content.ts        links, trap copy, and FAQ copy
  site.ts           public URL, name, and description (server-side)
  source.ts         Fumadocs MDX source loader
  mdx-components.tsx MDX component overrides (Steps, Tabs, Callout, Accordion)
  scroll.ts         scroll geometry shared by the film and the glide
  useScene.ts       loads a three.js scene after first paint, or once near the viewport
  math.ts           small easing helpers
scenes/             three.js, framework-free: each mount function returns { dispose }
  toilet.ts         the hero scene
  globe.ts          the globe -> staircase -> cloud film
  points.ts         the dot/ring point shader used in the film
  renderer.ts       shared renderer setup and disposal
```

The scenes are plain TypeScript modules that take DOM elements and own their render loop; React only
mounts them and passes in the elements they measure. Scroll drives everything through
`getBoundingClientRect`, so the page stays a normal scrolling document.

## Deploy

`.github/workflows/website.yml` builds and publishes to GitHub Pages on pushes to `main`. It sets
`PAGES_BASE_PATH` (the `/<repo>` prefix of a project site) and `SITE_URL` (the public URL, used for
canonical links, the sitemap, and social cards). Builds without them work as if served from `/` on
localhost.
