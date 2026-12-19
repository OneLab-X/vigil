# Module videos

Six ~20 s explainers for the "How it works" page (`site/src/pages/how-it-works.astro`), one per step:
collect, detect, correlate, investigate, respond, decide. Built with [HyperFrames](https://hyperframes.heygen.com) (HTML → MP4).

- `modules.mjs` — copy, drawn scenes and timing for each video (edit text here)
- `shared.css` — look shared by all six
- `build.mjs` — generates one HyperFrames project per module (`video/<slug>/`, git-tracked sources)
- `render.mjs` — renders to `site/public/videos/<slug>.mp4` + `<slug>.jpg` poster
- `checkall.sh` — `hyperframes check` on all six

```bash
node video/build.mjs [slug...]   # regenerate project(s) after editing modules.mjs or shared.css
video/checkall.sh                # lint + layout + contrast
node video/render.mjs [slug...]  # re-render MP4s; commit the files in site/public/videos/
```

The product screens at the end of each video are taken from `docs/wiki/images`. Videos are silent; captions are burned in.
