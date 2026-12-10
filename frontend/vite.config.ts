import { createHash } from "node:crypto";
import { defineConfig, type Plugin } from "vite";
// Astryx builds its popover fallback rules (@position-try) at runtime and
// injects them as a <style> element, which the operator console's CSP
// (style-src 'self') blocks, so menus and tooltips could not flip away from
// a viewport edge. Astryx skips the injection when an element with this id
// already exists, so the build writes the same rules to a static, hashed
// stylesheet and links it under that id.
import {
  SLIDE_RULES_ID,
  slideRulesCss,
} from "./node_modules/@astryxdesign/core/dist/Layer/layerSlideRules.js";

function astryxLayerRules(): Plugin {
  const source = slideRulesCss();
  const hash = createHash("sha256").update(source).digest("hex").slice(0, 10);
  const fileName = `assets/astryx-layer-rules-${hash}.css`;
  return {
    name: "astryx-layer-rules",
    apply: "build",
    generateBundle() {
      this.emitFile({ type: "asset", fileName, source });
    },
    transformIndexHtml: () => [
      {
        tag: "link",
        attrs: {
          rel: "stylesheet",
          id: SLIDE_RULES_ID,
          href: `/operator/${fileName}`,
        },
        injectTo: "head",
      },
    ],
  };
}

export default defineConfig({
  base: "/operator/",
  plugins: [astryxLayerRules()],
  build: {
    outDir: "../internal/httpapi/ui",
    emptyOutDir: true,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react",
              test: /node_modules\/(react|react-dom|scheduler)\//,
              priority: 20,
            },
            {
              name: "astryx",
              test: /node_modules\/@astryxdesign\//,
              priority: 10,
            },
          ],
        },
      },
    },
  },
});
