// @ts-check
import { defineConfig } from 'astro/config';
import mdx from '@astrojs/mdx';
import { unified } from '@astrojs/markdown-remark';
import sitemap from '@astrojs/sitemap';
import expressiveCode from 'astro-expressive-code';
import remarkMath from 'remark-math';
import rehypeKatex from 'rehype-katex';
import rehypeMermaid from 'rehype-mermaid';
import { remarkReadingTime } from './src/plugins/remark-reading-time.mjs';
import { remarkMermaidPre } from './src/plugins/remark-mermaid-pre.mjs';

export default defineConfig({
  site: 'https://aboudzein.github.io',
  base: '/bayt',
  trailingSlash: 'ignore',
  integrations: [
    // Must come before mdx() so Expressive Code handles fenced blocks in .mdx files.
    expressiveCode({
      themes: ['github-light', 'github-dark'],
      themeCssSelector: (theme) => `[data-theme='${theme.type}']`,
      useDarkModeMediaQuery: false,
      styleOverrides: {
        borderRadius: '6px',
        codeFontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
        codeFontSize: '0.875rem',
        uiFontFamily: 'inherit',
      },
      defaultProps: { wrap: false },
    }),
    mdx(),
    sitemap(),
  ],
  markdown: {
    processor: unified({
      // Mermaid blocks become <pre class="mermaid"> before Expressive Code sees them,
      // then rehype-mermaid renders them to inline SVG at build time (no client JS).
      remarkPlugins: [remarkReadingTime, remarkMath, remarkMermaidPre],
      rehypePlugins: [
        // The HTML is for the eye, the hidden MathML for screen readers.
        [rehypeKatex, { output: 'htmlAndMathml', throwOnError: true }],
        [
          rehypeMermaid,
          {
            strategy: 'inline-svg',
            css: new URL('./src/styles/mermaid-font.css', import.meta.url),
            mermaidConfig: {
              theme: 'neutral',
              // Narrow enough to fit a phone without scrolling.
              sequence: { actorMargin: 24, width: 110, height: 44, diagramMarginX: 8 },
              flowchart: { nodeSpacing: 24, rankSpacing: 32, subGraphTitleMargin: { top: 6, bottom: 18 } },
              fontFamily: 'Inter, "IBM Plex Sans Arabic", sans-serif',
              themeVariables: { noteBkgColor: '#f8e9e0', noteTextColor: '#1d1f22', noteBorderColor: '#d9a88f' },
            },
          },
        ],
      ],
    }),
  },
});
