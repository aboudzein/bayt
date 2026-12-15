export const SITE = {
  title: 'OpenSecond Runtime',
  description:
    'Standalone Rust systems primitives, written to be read: who a machine is, whom it trusts, and what crosses the wire.',
  author: 'aboudzein',
  github: 'https://github.com/opensecond/runtime',
  blog: 'https://aboudzein.github.io',
  basePath: '',
};

export function withBase(path: string): string {
  const clean = path.startsWith('/') ? path : `/${path}`;
  return `${SITE.basePath}${clean}`;
}
