import { createHmac, timingSafeEqual } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  buildNotification,
  validateNotificationTarget
} from '../../src/core/notifications.js';

const event = {
  schema: 'toolip.dev/notification/v1' as const,
  id: 'a'.repeat(64),
  kind: 'critical-introduced' as const,
  createdAt: '2026-12-02T10:00:00.000Z',
  count: 3
};
const key = Buffer.alloc(32, 1);
describe('developer-owned summary notifications', () => {
  it('emits only a fixed summary, never arbitrary input fields', () => {
    const payload = buildNotification(
      { ...event, source: 'SECRET_DO_NOT_SEND' },
      'slack'
    );
    expect(JSON.parse(payload.body)).toEqual({
      text: 'Toolip: 3 newly introduced critical findings.'
    });
    expect(payload.body).not.toContain('SECRET_DO_NOT_SEND');
  });
  it('signs generic delivery body, exact event ID and key ID', () => {
    const payload = buildNotification(event, 'webhook', {
      key,
      keyId: 'rotation-1'
    });
    const expected = createHmac('sha256', key)
      .update(`${event.createdAt}\n${event.id}\nrotation-1\n${payload.body}`)
      .digest('hex');
    expect(
      timingSafeEqual(
        Buffer.from(payload.headers['x-toolip-signature'] ?? ''),
        Buffer.from(`sha256=${expected}`)
      )
    ).toBe(true);
    expect(payload.headers['idempotency-key']).toBe(event.id);
  });
  it('rejects invalid timestamps, counts, identifiers and absent signing keys', () => {
    for (const change of [
      { id: '../escape' },
      { createdAt: 'invalid' },
      { count: -1 },
      { count: 1000001 }
    ])
      expect(() =>
        buildNotification({ ...event, ...change }, 'slack')
      ).toThrow();
    expect(() => buildNotification(event, 'webhook')).toThrow();
  });
  it('enforces explicit HTTPS host identity and rejects credentials and unsafe protocols', () => {
    expect(
      validateNotificationTarget(
        'slack',
        'https://hooks.slack.com/services/A/B/C',
        ['hooks.slack.com']
      ).hostname
    ).toBe('hooks.slack.com');
    for (const url of [
      'http://hooks.slack.com/x',
      'https://hooks.slack.com.evil/x',
      'https://user:pass@hooks.slack.com/x',
      'https://hooks.slack.com:444/x',
      'https://hooks.slack.com/x#frag'
    ])
      expect(() =>
        validateNotificationTarget('slack', url, ['hooks.slack.com'])
      ).toThrow();
    expect(() =>
      validateNotificationTarget('webhook', 'https://example.org/hook', [])
    ).toThrow();
  });
  it('produces Teams adaptive-card payload with no arbitrary markup', () => {
    const card = JSON.parse(buildNotification(event, 'teams').body);
    expect(card.type).toBe('message');
    expect(card.attachments[0].content.body[0].text).toBe(
      'Toolip: 3 newly introduced critical findings.'
    );
  });
});
