import { describe, expect, it } from 'vitest';
import { toolipConfigSchema } from '../src/core/config/schema.js';
describe('maintenance configuration compatibility', () => {
  it('preserves explicit string-keyed rules and scoped overrides', () => {
    const config = toolipConfigSchema.parse({ rules: { 'TLP-TEST': { enabled: false, severity: 'high', paths: [{pattern:'src/**',severity:'medium'}] } } });
    expect(config.rules['TLP-TEST']).toEqual({enabled:false,severity:'high',paths:[{pattern:'src/**',severity:'medium'}]});
  });
  it('retains empty defaults and rejects invalid rule values', () => {
    expect(toolipConfigSchema.parse({}).rules).toEqual({});
    expect(toolipConfigSchema.safeParse({rules:{ 'TLP-TEST': {enabled:'false'} }}).success).toBe(false);
  });
});
