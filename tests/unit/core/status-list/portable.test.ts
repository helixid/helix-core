// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

import { describe, expect, it } from 'vitest';
import { createStatusList, getBit, setBit } from '../../../../src/core/status-list/index.js';

const header = (encoded: string): Buffer => Buffer.from(encoded.replace(/-/g, '+').replace(/_/g, '/'), 'base64').subarray(0, 10);

describe('status list encoding', () => {
  it('writes the same bytes on every platform: the gzip OS byte is 255 ("unknown"), not the machine\'s', () => {
    const empty = createStatusList(64);
    expect(header(empty)[9]).toBe(0xff);
    const flipped = setBit(empty, 5, 1);
    expect(header(flipped)[9]).toBe(0xff);
    expect(getBit(flipped, 5)).toBe(1);
    // A fixed list encodes to fixed text, whatever the platform.
    expect(empty).toBe('H4sIAAAAAAAA_2NggAAAad8iZQgAAAA');
  });
});
