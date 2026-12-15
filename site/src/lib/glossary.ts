import { getCollection, type CollectionEntry } from 'astro:content';
import { withBase } from '../consts';

export type Lang = 'en' | 'ar';
export type GlossaryEntry = CollectionEntry<'glossary'>;

export const SITE_ORIGIN = 'https://bayt.craftnotes.dev';

export const MODULE_META: Record<
  string,
  { crateName: string; enPath: string; arPath?: string }
> = {
  identity: {
    crateName: 'opensecond-runtime-identity',
    enPath: withBase('/identity/'),
    arPath: withBase('/ar/identity/'),
  },
  install: {
    crateName: 'opensecond-install',
    enPath: withBase('/install/'),
    arPath: withBase('/ar/install/'),
  },
  capability: {
    crateName: 'opensecond-capability',
    enPath: withBase('/capability/'),
    arPath: withBase('/ar/capability/'),
  },
  durable: {
    crateName: 'opensecond-durable',
    enPath: withBase('/durable/'),
    arPath: withBase('/ar/durable/'),
  },
  vault: {
    crateName: 'opensecond-vault',
    enPath: withBase('/vault/'),
    arPath: withBase('/ar/vault/'),
  },
  rebac: {
    crateName: 'opensecond-rebac',
    enPath: withBase('/rebac/'),
    arPath: withBase('/ar/rebac/'),
  },
  fleet: {
    crateName: 'opensecond-fleet',
    enPath: withBase('/fleet/'),
    arPath: withBase('/ar/fleet/'),
  },
  'agent-turn': {
    crateName: 'opensecond-agent-turn',
    enPath: withBase('/agent-turn/'),
    arPath: withBase('/ar/agent-turn/'),
  },
};

export async function getSortedGlossary(): Promise<GlossaryEntry[]> {
  const entries = await getCollection('glossary');
  const knownIds = new Set(entries.map((entry) => entry.id));

  for (const entry of entries) {
    for (const relatedId of entry.data.related) {
      if (!knownIds.has(relatedId)) {
        throw new Error(
          `Glossary entry "${entry.id}" references unknown related slug "${relatedId}"`,
        );
      }
    }
  }

  return entries.sort((a, b) => a.id.localeCompare(b.id));
}

export function toPublicGlossaryItem(entry: GlossaryEntry) {
  return {
    slug: entry.id,
    en: entry.data.en,
    ar: entry.data.ar,
    related: entry.data.related,
    modules: entry.data.modules,
    urls: {
      en: `${SITE_ORIGIN}${withBase(`/glossary/${entry.id}/`)}`,
      ar: `${SITE_ORIGIN}${withBase(`/ar/glossary/${entry.id}/`)}`,
    },
  };
}

export interface PopoverTermItem {
  title: string;
  englishTitle?: string;
  short_intuition: string;
  real_life_example: string;
  url: string;
}

/** The cards of one page, in its language only; an Arabic card also gives the English name. */
export function toPopoverPayload(
  entries: GlossaryEntry[],
  lang: Lang,
): Record<string, PopoverTermItem> {
  return Object.fromEntries(
    entries.map(({ id, data }) => [
      id,
      {
        title: data[lang].title,
        englishTitle: lang === 'ar' ? data.en.title : undefined,
        short_intuition: data[lang].short_intuition,
        real_life_example: data[lang].real_life_example,
        url: withBase(lang === 'ar' ? `/ar/glossary/${id}/` : `/glossary/${id}/`),
      },
    ]),
  );
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function renderInlineFormatting(raw: string): string {
  return raw
    .split(/(`[^`]+`)/g)
    .map((segment) => {
      if (segment.startsWith('`') && segment.endsWith('`') && segment.length >= 2) {
        return `<code dir="ltr">${escapeHtml(segment.slice(1, -1))}</code>`;
      }
      return escapeHtml(segment)
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
        .replace(/\*([^*]+)\*/g, '<em>$1</em>');
    })
    .join('');
}

export function renderProseParagraphs(text: string): string[] {
  return text
    .trim()
    .split(/\n\s*\n/)
    .map((paragraph) => renderInlineFormatting(paragraph.trim()))
    .filter(Boolean);
}
