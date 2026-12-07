import { describe, expect, it } from 'vitest';
import { mapOsvAdvisoryEvidence } from '../../src/core/diff/pr-scan.js';

describe('OSV advisory evidence mapping', () => {
  it('retains exact-package fixes and suppresses conflicting provider severity', () => {
    const result = mapOsvAdvisoryEvidence(
      [
        {
          id: 'GHSA-OLD',
          aliases: ['CVE-2024-1234'],
          affected: [
            {
              package: { ecosystem: 'npm', name: 'alpha' },
              ranges: [{ events: [{ introduced: '0' }, { fixed: '1.1.0' }] }]
            }
          ],
          database_specific: { severity: 'MODERATE' }
        },
        {
          id: 'CVE-2024-1234',
          aliases: ['GHSA-old'],
          affected: [
            {
              package: { ecosystem: 'npm', name: 'alpha' },
              ranges: [{ events: [{ introduced: '0' }, { fixed: '1.2.0' }] }]
            },
            {
              package: { ecosystem: 'npm', name: 'unrelated' },
              ranges: [{ events: [{ introduced: '0' }, { fixed: '9.9.9' }] }]
            }
          ],
          database_specific: { severity: 'HIGH' }
        },
        { id: '' }
      ],
      { ecosystem: 'npm', name: 'alpha' }
    );

    expect(result.invalidRecordCount).toBe(1);
    expect(result.advisories).toEqual([
      {
        id: 'CVE-2024-1234',
        aliases: ['CVE-2024-1234', 'GHSA-OLD'],
        providerSeverities: ['high', 'medium'],
        fixedVersions: ['1.1.0', '1.2.0']
      }
    ]);
  });

  it('bounds retained aliases and fixed versions and ignores unknown severity', () => {
    const result = mapOsvAdvisoryEvidence(
      [
        {
          id: 'GHSA-LIMIT',
          aliases: Array.from({ length: 40 }, (_, index) => 'ALIAS-' + index),
          affected: [
            {
              package: { ecosystem: 'npm', name: 'alpha' },
              ranges: [
                {
                  events: Array.from({ length: 24 }, (_, index) => ({
                    fixed: '1.' + index + '.0'
                  }))
                }
              ]
            }
          ],
          database_specific: { severity: 'urgent' }
        }
      ],
      { ecosystem: 'npm', name: 'alpha' }
    );

    expect(result.advisories[0]?.aliases).toHaveLength(32);
    expect(result.advisories[0]?.fixedVersions).toHaveLength(16);
    expect(result.advisories[0]?.providerSeverities).toEqual([]);
  });
});
