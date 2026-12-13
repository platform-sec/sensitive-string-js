import { describe, expect, it } from 'vitest';

import * as index from '../index.js';
import * as testing from '../testing.js';

describe('the /testing subpath', () => {
  it('holds the reset, which the root no longer exports', () => {
    expect(index).not.toHaveProperty('resetPlainWriteReports');
    expect(Object.keys(testing)).toEqual(['resetPlainWriteReports']);
  });
});
