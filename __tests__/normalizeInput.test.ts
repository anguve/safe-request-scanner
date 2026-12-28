import { normalizeInput } from '../src/utils/functions/normalizeInput';

describe('normalizeInput', () => {
  it('decodes URL-encoded payloads', () => {
    expect(normalizeInput('%3Cscript%3E')).toContain('<script>');
  });

  it('decodes basic HTML entities', () => {
    expect(normalizeInput('&lt;script&gt;')).toContain('<script>');
  });
});
