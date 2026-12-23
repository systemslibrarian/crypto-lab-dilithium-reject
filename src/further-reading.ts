/**
 * Further reading and Related demos at the end of the page.
 *
 * This page is drawn in TypeScript, footer included, so a static block in index.html cannot stand between the
 * Challenge and the footer. The two sections are rendered here from src/reading.json and src/related.json with
 * exactly the markup that scripts/reading-sync.mjs writes (copied from it). The script itself writes the same lists
 * into README.md (package.json "readingTargets").
 */
import records from './reading.json';
import related from './related.json';

interface ReadingRecord {
  label: string;
  citation: string;
  doi: string | null;
  officialSource?: string;
  linkLabel?: string;
  noDoiReason?: string;
  note: string;
}

interface RelatedLab {
  id: string;
  title: string;
}

const escape = (text: string): string =>
  String(text).replace(
    /[&<>"']/g,
    (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char] ?? char,
  );

const reference = (r: ReadingRecord): { url: string; label: string } => {
  if (r.doi) return { url: `https://doi.org/${r.doi}`, label: `doi:${r.doi}` };
  if (!r.officialSource?.startsWith('https://') || !r.noDoiReason || !r.linkLabel)
    throw new Error(`Missing official source metadata: ${r.label}`);
  return { url: r.officialSource, label: r.linkLabel };
};

const intro =
  'The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.';

const items = (records as ReadingRecord[])
  .map((r) => {
    const link = reference(r);
    return `      <li><strong>${escape(r.label)}.</strong> ${escape(r.citation)} <a href="${escape(link.url)}" target="_blank" rel="noopener noreferrer">${escape(link.label)}</a>. ${escape(r.note)}</li>`;
  })
  .join('\n');

const labUrl = (d: RelatedLab): string => `https://systemslibrarian.github.io/crypto-lab-${d.id}/`;

export const furtherReadingHtml = `<section id="further-reading" aria-labelledby="further-reading-title">
    <h2 id="further-reading-title">Further reading</h2>
    <p>${escape(intro)}</p>
    <ul role="list">
${items}
    </ul>
  </section>`;

export const relatedDemosHtml = `<nav class="related-demos" aria-labelledby="related-demos-title">
    <h2 id="related-demos-title">Related demos</h2>
    <ul role="list">
${(related as RelatedLab[]).map((d) => `      <li><a href="${escape(labUrl(d))}">${escape(d.title)}</a></li>`).join('\n')}
    </ul>
  </nav>`;
