import type { ThreatIntelResult } from '../src/shared/types.ts';

function withTimeout(ms: number): AbortSignal {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  // Ensure timer does not keep Node alive unnecessarily
  if (typeof timer.unref === 'function') {
    timer.unref();
  }
  return controller.signal;
}

async function checkGoogleSafeBrowsing(url: string): Promise<ThreatIntelResult> {
  const apiKey = process.env.SAFE_BROWSING_API_KEY?.trim();
  const checkedAt = new Date().toISOString();

  if (!apiKey) {
    return {
      provider: 'google_safe_browsing',
      label: 'Google Safe Browsing',
      configured: false,
      status: 'not_configured',
      summaryEn: 'API key not configured on server (SAFE_BROWSING_API_KEY). Local analysis only.',
      summaryTa: 'சர்வரில் API விசை அமைக்கப்படவில்லை. உள்ளூர் பகுப்பாய்வு மட்டுமே செயல்படுத்தப்பட்டது.',
      checkedAt,
    };
  }

  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: withTimeout(6000),
      body: JSON.stringify({
        client: { clientId: 'qr-shadow', clientVersion: '1.0.0' },
        threatInfo: {
          threatTypes: [
            'MALWARE',
            'SOCIAL_ENGINEERING',
            'UNWANTED_SOFTWARE',
            'POTENTIALLY_HARMFUL_APPLICATION',
          ],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }],
        },
      }),
    });

    if (!response.ok) {
      return {
        provider: 'google_safe_browsing',
        label: 'Google Safe Browsing',
        configured: true,
        status: 'unavailable',
        summaryEn: `External service returned HTTP ${response.status}. Result could not be verified.`,
        summaryTa: `வெளிப்புற சேவை HTTP ${response.status} பிழையை வழங்கியது. சரிபார்க்க முடியவில்லை.`,
        checkedAt,
      };
    }

    const data = (await response.json()) as { matches?: Array<{ threatType?: string }> };
    if (Array.isArray(data.matches) && data.matches.length > 0) {
      const types = data.matches.map((m) => m.threatType || 'THREAT').join(', ');
      return {
        provider: 'google_safe_browsing',
        label: 'Google Safe Browsing',
        configured: true,
        status: 'malicious_match',
        summaryEn: `Verified threat match reported: ${types}.`,
        summaryTa: `சரிபார்க்கப்பட்ட அச்சுறுத்தல் கண்டறியப்பட்டது: ${types}.`,
        details: types,
        checkedAt,
      };
    }

    return {
      provider: 'google_safe_browsing',
      label: 'Google Safe Browsing',
      configured: true,
      status: 'clean_no_match',
      summaryEn: 'No match found in Google Safe Browsing lists (does not guarantee complete safety).',
      summaryTa: 'Google Safe Browsing பட்டியலில் பொருத்தம் இல்லை (முழு பாதுகாப்பிற்கு உத்தரவாதம் அல்ல).',
      checkedAt,
    };
  } catch {
    return {
      provider: 'google_safe_browsing',
      label: 'Google Safe Browsing',
      configured: true,
      status: 'unavailable',
      summaryEn: 'Unable to reach Google Safe Browsing API within timeout.',
      summaryTa: 'Google Safe Browsing சேவையை தொடர்பு கொள்ள முடியவில்லை.',
      checkedAt,
    };
  }
}

async function checkVirusTotal(url: string): Promise<ThreatIntelResult> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  const checkedAt = new Date().toISOString();

  if (!apiKey) {
    return {
      provider: 'virustotal',
      label: 'VirusTotal',
      configured: false,
      status: 'not_configured',
      summaryEn: 'API key not configured on server (VIRUSTOTAL_API_KEY). Local analysis only.',
      summaryTa: 'சர்வரில் API விசை அமைக்கப்படவில்லை. உள்ளூர் பகுப்பாய்வு மட்டுமே செயல்படுத்தப்பட்டது.',
      checkedAt,
    };
  }

  try {
    const urlId = Buffer.from(url).toString('base64url');
    const endpoint = `https://www.virustotal.com/api/v3/urls/${encodeURIComponent(urlId)}`;
    const response = await fetch(endpoint, {
      method: 'GET',
      headers: { 'x-apikey': apiKey, Accept: 'application/json' },
      signal: withTimeout(6500),
    });

    if (response.status === 404) {
      return {
        provider: 'virustotal',
        label: 'VirusTotal',
        configured: true,
        status: 'clean_no_match',
        summaryEn: 'URL not previously indexed in VirusTotal cache. Unverified externally.',
        summaryTa: 'VirusTotal தரவுத்தளத்தில் இந்த முகவரி முன்பு பதிவு செய்யப்படவில்லை.',
        checkedAt,
      };
    }

    if (!response.ok) {
      return {
        provider: 'virustotal',
        label: 'VirusTotal',
        configured: true,
        status: 'unavailable',
        summaryEn: `VirusTotal lookup returned HTTP ${response.status}.`,
        summaryTa: `VirusTotal தேடல் HTTP ${response.status} பிழையை வழங்கியது.`,
        checkedAt,
      };
    }

    const data = (await response.json()) as {
      data?: {
        attributes?: {
          last_analysis_stats?: {
            malicious?: number;
            suspicious?: number;
            harmless?: number;
          };
        };
      };
    };

    const stats = data.data?.attributes?.last_analysis_stats;
    const malicious = stats?.malicious ?? 0;
    const suspicious = stats?.suspicious ?? 0;
    const harmless = stats?.harmless ?? 0;

    if (malicious > 0) {
      return {
        provider: 'virustotal',
        label: 'VirusTotal',
        configured: true,
        status: 'malicious_match',
        summaryEn: `${malicious} engine(s) flagged this URL as malicious (${suspicious} suspicious, ${harmless} harmless).`,
        summaryTa: `${malicious} பாதுகாப்பு இயந்திரங்கள் இதை தீங்கிழைக்கும் இணைப்பாக குறிப்பிட்டன.`,
        details: `malicious=${malicious}, suspicious=${suspicious}, harmless=${harmless}`,
        checkedAt,
      };
    }

    if (suspicious > 0) {
      return {
        provider: 'virustotal',
        label: 'VirusTotal',
        configured: true,
        status: 'suspicious_match',
        summaryEn: `${suspicious} engine(s) flagged this URL as suspicious (${harmless} harmless).`,
        summaryTa: `${suspicious} பாதுகாப்பு இயந்திரங்கள் இதை சந்தேகத்திற்குரியதாக குறிப்பிட்டன.`,
        details: `suspicious=${suspicious}, harmless=${harmless}`,
        checkedAt,
      };
    }

    return {
      provider: 'virustotal',
      label: 'VirusTotal',
      configured: true,
      status: 'clean_no_match',
      summaryEn: `No malicious vendor flags (${harmless} harmless). Always verify context before opening.`,
      summaryTa: `தீங்கிழைக்கும் குறிப்புகள் இல்லை (${harmless} பாதுகாப்பானவை). இருப்பினும் கவனமாக சரிபார்க்கவும்.`,
      details: `harmless=${harmless}`,
      checkedAt,
    };
  } catch {
    return {
      provider: 'virustotal',
      label: 'VirusTotal',
      configured: true,
      status: 'unavailable',
      summaryEn: 'Unable to reach VirusTotal API within timeout.',
      summaryTa: 'VirusTotal சேவையை தொடர்பு கொள்ள முடியவில்லை.',
      checkedAt,
    };
  }
}

async function checkUrlhaus(url: string): Promise<ThreatIntelResult> {
  const authKey = process.env.URLHAUS_AUTH_KEY?.trim();
  const checkedAt = new Date().toISOString();

  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    if (authKey) {
      headers['Auth-Key'] = authKey;
    }

    const body = new URLSearchParams({ url });
    const response = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers,
      body: body.toString(),
      signal: withTimeout(6000),
    });

    if (!response.ok) {
      return {
        provider: 'urlhaus',
        label: 'URLhaus (abuse.ch)',
        configured: Boolean(authKey),
        status: authKey ? 'unavailable' : 'not_configured',
        summaryEn: authKey
          ? `URLhaus returned HTTP ${response.status}.`
          : 'URLhaus lookup requires an Auth-Key (URLHAUS_AUTH_KEY) or is temporarily unavailable.',
        summaryTa: 'URLhaus தேடல் தற்போது கிடைக்கவில்லை. உள்ளூர் பகுப்பாய்வு மட்டுமே செயல்படுத்தப்பட்டது.',
        checkedAt,
      };
    }

    const data = (await response.json()) as {
      query_status?: string;
      threat?: string;
      url_status?: string;
    };

    if (data.query_status === 'ok') {
      return {
        provider: 'urlhaus',
        label: 'URLhaus (abuse.ch)',
        configured: true,
        status: 'malicious_match',
        summaryEn: `Verified malware distribution entry found (${data.threat || 'malware'}, status: ${data.url_status || 'unknown'}).`,
        summaryTa: `URLhaus தரவுத்தளத்தில் தீங்கிழைக்கும் இணைப்பு உறுதிப்படுத்தப்பட்டது (${data.threat || 'malware'}).`,
        details: `threat=${data.threat || 'unknown'}, url_status=${data.url_status || 'unknown'}`,
        checkedAt,
      };
    }

    return {
      provider: 'urlhaus',
      label: 'URLhaus (abuse.ch)',
      configured: Boolean(authKey),
      status: 'clean_no_match',
      summaryEn: 'No active malware record found in URLhaus database (not a safety guarantee).',
      summaryTa: 'URLhaus தரவுத்தளத்தில் தீங்கிழைக்கும் பதிவு இல்லை (முழு பாதுகாப்புக்கான உத்தரவாதம் அல்ல).',
      checkedAt,
    };
  } catch {
    return {
      provider: 'urlhaus',
      label: 'URLhaus (abuse.ch)',
      configured: Boolean(authKey),
      status: 'unavailable',
      summaryEn: 'URLhaus endpoint unreachable from server environment.',
      summaryTa: 'சர்வரில் இருந்து URLhaus சேவையை அணுக முடியவில்லை.',
      checkedAt,
    };
  }
}

export async function runExternalThreatIntel(
  normalizedUrl: string | null,
  enabled: boolean,
  isSimulated: boolean,
): Promise<ThreatIntelResult[]> {
  const checkedAt = new Date().toISOString();

  if (isSimulated) {
    return [
      {
        provider: 'google_safe_browsing',
        label: 'Google Safe Browsing',
        configured: Boolean(process.env.SAFE_BROWSING_API_KEY?.trim()),
        status: 'simulated',
        summaryEn: 'Simulated test case — external API call skipped to avoid querying sample URLs.',
        summaryTa: 'மாதிரி சோதனை வழக்கு — வெளிப்புற API அழைப்பு தவிர்க்கப்பட்டது.',
        checkedAt,
      },
      {
        provider: 'virustotal',
        label: 'VirusTotal',
        configured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
        status: 'simulated',
        summaryEn: 'Simulated test case — not presented as real-world verified threat intelligence.',
        summaryTa: 'மாதிரி சோதனை வழக்கு — உண்மையான அச்சுறுத்தல் தகவலாக காட்டப்படவில்லை.',
        checkedAt,
      },
      {
        provider: 'urlhaus',
        label: 'URLhaus (abuse.ch)',
        configured: Boolean(process.env.URLHAUS_AUTH_KEY?.trim()),
        status: 'simulated',
        summaryEn: 'Simulated test case — scored strictly by the local heuristic engine.',
        summaryTa: 'மாதிரி சோதனை வழக்கு — உள்ளூர் பகுப்பாய்வு இயந்திரத்தால் மட்டுமே மதிப்பிடப்பட்டது.',
        checkedAt,
      },
    ];
  }

  if (!normalizedUrl || !enabled) {
    const reasonEn = !enabled
      ? 'External threat intelligence checks are turned off in Settings.'
      : 'Payload is not an HTTP/HTTPS URL; external URL reputation lookup skipped.';
    const reasonTa = !enabled
      ? 'அமைப்புகளில் வெளிப்புற அச்சுறுத்தல் சோதனைகள் முடக்கப்பட்டுள்ளன.'
      : 'இது HTTP/HTTPS இணைய முகவரி அல்ல; வெளிப்புற சோதனை தவிர்க்கப்பட்டது.';
    return [
      {
        provider: 'google_safe_browsing',
        label: 'Google Safe Browsing',
        configured: Boolean(process.env.SAFE_BROWSING_API_KEY?.trim()),
        status: 'skipped_non_url',
        summaryEn: reasonEn,
        summaryTa: reasonTa,
        checkedAt,
      },
      {
        provider: 'virustotal',
        label: 'VirusTotal',
        configured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
        status: 'skipped_non_url',
        summaryEn: reasonEn,
        summaryTa: reasonTa,
        checkedAt,
      },
      {
        provider: 'urlhaus',
        label: 'URLhaus (abuse.ch)',
        configured: Boolean(process.env.URLHAUS_AUTH_KEY?.trim()),
        status: 'skipped_non_url',
        summaryEn: reasonEn,
        summaryTa: reasonTa,
        checkedAt,
      },
    ];
  }

  return Promise.all([
    checkGoogleSafeBrowsing(normalizedUrl),
    checkVirusTotal(normalizedUrl),
    checkUrlhaus(normalizedUrl),
  ]);
}
