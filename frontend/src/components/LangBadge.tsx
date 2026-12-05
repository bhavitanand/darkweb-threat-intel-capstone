import { languageName } from '../lib';
import { Chip } from './ui';

/** "RU", "ES"... shown only when a post is not in English. */
export default function LangBadge({ lang }: { lang?: string }) {
  if (!lang || lang === 'en') return null;
  return (
    <span title={`Written in ${languageName(lang)}`}>
      <Chip tone="amber">{lang.toUpperCase()}<span className="sr-only"> ({languageName(lang)})</span></Chip>
    </span>
  );
}
