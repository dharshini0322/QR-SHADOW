import type {
  ContentType,
  RiskLevel,
  ThreatFinding,
  UrlStructure,
} from './types.ts';

const SUSPICIOUS_KEYWORDS: string[] = [
  'login',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'secure',
  'account',
  'update',
  'banking',
  'bank',
  'password',
  'passwd',
  'confirm',
  'wallet',
  'suspend',
  'suspended',
  'urgent',
  'claim',
  'reward',
  'prize',
  'bonus',
  'otp',
  'kyc',
  'webscr',
  'billing',
  'refund',
  'unlock',
  'auth',
  'ebayisapi',
  'invoice',
  'upi',
  'cashback',
  'reset',
  'recovery',
  'credential',
  'alert',
  'giftcard',
];

const URL_SHORTENERS = new Set<string>([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'shorturl.at',
  'rb.gy',
  'cutt.ly',
  'tiny.cc',
  'rebrand.ly',
  's.id',
  'lnkd.in',
  'shorte.st',
  'clck.ru',
  'v.gd',
  'bl.ink',
  'snip.ly',
  'qrco.de',
]);

const RISKY_TLDS = new Set<string>([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'xyz',
  'top',
  'click',
  'work',
  'support',
  'buzz',
  'rest',
  'kim',
  'country',
  'stream',
  'download',
  'gq',
  'loan',
  'win',
  'bid',
  'racing',
  'party',
]);

const REDIRECT_PARAMS = new Set<string>([
  'redirect',
  'redirect_uri',
  'redirect_url',
  'url',
  'next',
  'target',
  'goto',
  'dest',
  'destination',
  'return',
  'return_to',
  'returnto',
  'redir',
  'continue',
  'out',
  'r',
  'u',
  'forward',
  'link',
]);

const DANGEROUS_EXTENSIONS = [
  '.apk',
  '.exe',
  '.bat',
  '.cmd',
  '.scr',
  '.msi',
  '.ps1',
  '.vbs',
  '.hta',
  '.jar',
  '.pif',
  '.iso',
  '.dmg',
];

const TARGET_BRANDS: Array<{ name: string; domain: string; lookalikes: string[] }> = [
  { name: 'PayPal', domain: 'paypal.com', lookalikes: ['paypa1', 'pay-pal', 'paypaI', 'ppal', 'paypall'] },
  { name: 'Google', domain: 'google.com', lookalikes: ['g00gle', 'go0gle', 'goog1e', 'googie', 'gooqle'] },
  { name: 'Microsoft', domain: 'microsoft.com', lookalikes: ['micros0ft', 'rnicrosoft', 'microsft', 'micr0soft'] },
  { name: 'Apple', domain: 'apple.com', lookalikes: ['app1e', 'aple', 'appIe', 'icloud-verify'] },
  { name: 'Amazon', domain: 'amazon.com', lookalikes: ['arnazon', 'amaz0n', 'amazn', 'arnaz0n'] },
  { name: 'Facebook', domain: 'facebook.com', lookalikes: ['faceb00k', 'facebok', 'fb-verify', 'meta-verify'] },
  { name: 'Netflix', domain: 'netflix.com', lookalikes: ['netf1ix', 'netflx', 'netfllx'] },
  { name: 'WhatsApp', domain: 'whatsapp.com', lookalikes: ['whatsap', 'whatsapp-web', 'whtsapp'] },
  { name: 'SBI Bank', domain: 'onlinesbi.sbi', lookalikes: ['sbi-online', 'sbikyc', 'onlinesbi-', 'sbi-verify'] },
  { name: 'HDFC Bank', domain: 'hdfcbank.com', lookalikes: ['hdfc-kyc', 'hdfcbank-', 'hdfc-verify', 'hdfcnet'] },
  { name: 'ICICI Bank', domain: 'icicibank.com', lookalikes: ['icici-kyc', 'icicibank-', 'icici-verify'] },
  { name: 'Instagram', domain: 'instagram.com', lookalikes: ['instagrarn', '1nstagram', 'insta-verify'] },
];

export function defangUrl(input: string): string {
  return input
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

function isIpv4Literal(host: string): boolean {
  const clean = host.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) {
    return true;
  }
  // Hex, octal, or single integer IP representations (e.g., 0x7f000001 or 2130706433)
  if (/^0x[0-9a-f]+$/i.test(clean) || /^\d{8,10}$/.test(clean)) {
    return true;
  }
  if (/^(0x[0-9a-f]+|0\d+|\d+)(\.(0x[0-9a-f]+|0\d+|\d+)){3}$/i.test(clean)) {
    return true;
  }
  return false;
}

function isIpv6Literal(host: string): boolean {
  return host.startsWith('[') && host.endsWith(']') && host.includes(':');
}

function hasNonAsciiChars(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) > 127) {
      return true;
    }
  }
  return false;
}

function calculateEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function classifyRiskLevel(score: number): RiskLevel {
  if (score >= 60) return 'HIGH RISK';
  if (score >= 30) return 'SUSPICIOUS';
  return 'LOW RISK';
}

export function parseQrPayload(rawInput: string): UrlStructure {
  const raw = rawInput.trim();
  const lower = raw.toLowerCase();

  let contentType: ContentType = 'text';
  if (lower.startsWith('javascript:') || lower.startsWith('vbscript:') || lower.startsWith('file:')) {
    contentType = 'script_uri';
  } else if (lower.startsWith('data:')) {
    contentType = 'data_uri';
  } else if (lower.startsWith('wifi:')) {
    contentType = 'wifi';
  } else if (lower.startsWith('mailto:')) {
    contentType = 'mailto';
  } else if (lower.startsWith('tel:')) {
    contentType = 'tel';
  } else if (lower.startsWith('sms:') || lower.startsWith('smsto:')) {
    contentType = 'sms';
  } else if (/^https?:\/\//i.test(raw)) {
    contentType = 'url';
  } else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+([/:?#]|$)/i.test(raw) && !raw.includes(' ')) {
    contentType = 'url';
  }

  if (contentType !== 'url') {
    const protocolMatch = raw.match(/^([a-z][a-z0-9+.-]*):/i);
    return {
      contentType,
      normalizedUrl: null,
      protocol: protocolMatch ? `${protocolMatch[1].toLowerCase()}:` : null,
      domain: null,
      port: null,
      path: null,
      query: null,
      fragment: null,
      subdomainDepth: 0,
      urlLength: raw.length,
      hasCredentials: false,
      isIpBased: false,
      isPunycode: false,
      isShortener: false,
      defangedUrl: defangUrl(raw),
    };
  }

  const candidate = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
  try {
    const parsed = new URL(candidate);
    const host = parsed.hostname.toLowerCase();
    const isIpBased = isIpv4Literal(host) || isIpv6Literal(host);
    const labels = host.split('.').filter(Boolean);
    const subdomainDepth = isIpBased ? 0 : Math.max(0, labels.length - 2);
    const hasCredentials = Boolean(parsed.username || parsed.password || raw.includes('@') && raw.indexOf('@') < raw.indexOf('/', 8));
    const isPunycode = host.includes('xn--') || hasNonAsciiChars(host);
    const strippedHost = host.replace(/^www\./, '');
    const isShortener = URL_SHORTENERS.has(host) || URL_SHORTENERS.has(strippedHost);

    return {
      contentType: 'url',
      normalizedUrl: parsed.href,
      protocol: parsed.protocol.toLowerCase(),
      domain: host,
      port: parsed.port || null,
      path: parsed.pathname || '/',
      query: parsed.search || null,
      fragment: parsed.hash || null,
      subdomainDepth,
      urlLength: raw.length,
      hasCredentials,
      isIpBased,
      isPunycode,
      isShortener,
      defangedUrl: defangUrl(parsed.href),
    };
  } catch {
    return {
      contentType: 'text',
      normalizedUrl: null,
      protocol: null,
      domain: null,
      port: null,
      path: null,
      query: null,
      fragment: null,
      subdomainDepth: 0,
      urlLength: raw.length,
      hasCredentials: raw.includes('@'),
      isIpBased: false,
      isPunycode: raw.toLowerCase().includes('xn--'),
      isShortener: false,
      defangedUrl: defangUrl(raw),
    };
  }
}

export interface LocalAnalysisOutput {
  structure: UrlStructure;
  findings: ThreatFinding[];
  riskScore: number;
  riskLevel: RiskLevel;
}

export function analyzeQrContent(rawInput: string): LocalAnalysisOutput {
  const raw = rawInput.trim();
  const structure = parseQrPayload(raw);
  const findings: ThreatFinding[] = [];
  let score = 0;

  const pushFinding = (finding: Omit<ThreatFinding, 'id'>) => {
    findings.push({
      ...finding,
      id: `${finding.code}-${findings.length + 1}`,
    });
    score += finding.scoreImpact;
  };

  if (!raw) {
    return {
      structure,
      findings: [],
      riskScore: 0,
      riskLevel: 'LOW RISK',
    };
  }

  // 1. Dangerous URI schemes
  if (structure.contentType === 'script_uri' || structure.contentType === 'data_uri') {
    pushFinding({
      code: 'DANGEROUS_SCHEME',
      severity: 'critical',
      scoreImpact: 80,
      category: 'local_heuristic',
      verified: false,
      evidence: structure.protocol ?? raw.slice(0, 32),
      titleEn: 'Dangerous executable URI scheme',
      titleTa: 'ஆபத்தான இயங்கக்கூடிய URI திட்டம்',
      explanationEn:
        'This QR code contains a script, local file, or embedded data URI rather than a standard web address. Opening it can execute unwanted code or deliver hidden phishing HTML.',
      explanationTa:
        'இந்த QR குறியீட்டில் சாதாரண இணைய முகவரிக்கு பதிலாக ஸ்கிரிப்ட், உள்ளூர் கோப்பு அல்லது உட்பொதிக்கப்பட்ட தரவு URI உள்ளது. இதைத் திறப்பதால் தீங்கிழைக்கும் குறியீடு இயங்கக்கூடும்.',
      recommendationEn: 'Do not open or copy this payload into a browser address bar.',
      recommendationTa: 'இந்த இணைப்பை உலாவியில் திறக்கவோ ஒட்டவோ வேண்டாம்.',
    });
  }

  // 2. Non-URL structured payloads
  if (structure.contentType === 'wifi') {
    const isOpen = /T:nopass/i.test(raw) || !/P:[^;]+/i.test(raw);
    pushFinding({
      code: isOpen ? 'WIFI_OPEN_NETWORK' : 'WIFI_CONFIG_QR',
      severity: isOpen ? 'medium' : 'info',
      scoreImpact: isOpen ? 32 : 8,
      category: 'local_heuristic',
      verified: false,
      evidence: raw.slice(0, 80),
      titleEn: isOpen ? 'Open (unencrypted) Wi-Fi configuration' : 'Wi-Fi network configuration payload',
      titleTa: isOpen ? 'பாதுகாப்பற்ற (மறைகுறியாக்கப்படாத) Wi-Fi அமைப்பு' : 'Wi-Fi நெட்வொர்க் அமைப்பு தரவு',
      explanationEn: isOpen
        ? 'This QR code attempts to join a Wi-Fi network without password encryption. Attackers can intercept traffic on rogue open hotspots.'
        : 'This QR code automatically configures a Wi-Fi connection. Verify the network name (SSID) matches the trusted venue before joining.',
      explanationTa: isOpen
        ? 'இந்த QR குறியீடு கடவுச்சொல் இல்லாத Wi-Fi நெட்வொர்க்கில் இணைக்க முயற்சிக்கிறது. இது உங்கள் தரவை இடைமறிக்க வாய்ப்புள்ளது.'
        : 'இந்த QR குறியீடு தானாக Wi-Fi இணைப்பை அமைக்கும். இணைப்பதற்கு முன் நெட்வொர்க் பெயரை சரிபார்க்கவும்.',
      recommendationEn: 'Confirm the SSID with staff or the network owner before connecting.',
      recommendationTa: 'இணைப்பதற்கு முன் நெட்வொர்க் உரிமையாளரிடம் பெயரை உறுதிப்படுத்தவும்.',
    });
  } else if (structure.contentType === 'sms' || structure.contentType === 'tel' || structure.contentType === 'mailto') {
    const lowerRaw = raw.toLowerCase();
    const hasUrgent = SUSPICIOUS_KEYWORDS.some((kw) => lowerRaw.includes(kw));
    pushFinding({
      code: 'DIRECT_ACTION_URI',
      severity: hasUrgent ? 'medium' : 'low',
      scoreImpact: hasUrgent ? 34 : 10,
      category: 'local_heuristic',
      verified: false,
      evidence: raw.slice(0, 80),
      titleEn: `Direct action payload (${structure.contentType.toUpperCase()})`,
      titleTa: `நேரடி செயல்பாட்டு இணைப்பு (${structure.contentType.toUpperCase()})`,
      explanationEn:
        'This QR code initiates a phone call, SMS, or email draft directly. Attackers use these for callback phishing (vishing) and premium-rate SMS fraud.',
      explanationTa:
        'இந்த QR குறியீடு நேரடியாக அழைப்பு, SMS அல்லது மின்னஞ்சலைத் தொடங்கும். மோசடியாளர்கள் இதை அழைப்பு மோசடிக்கு பயன்படுத்துகின்றனர்.',
      recommendationEn: 'Verify the recipient number or address independently before sending or calling.',
      recommendationTa: 'அழைப்பதற்கு அல்லது செய்தி அனுப்புவதற்கு முன் எண்ணை தனிப்பட்ட முறையில் சரிபார்க்கவும்.',
    });
  } else if (structure.contentType === 'text') {
    const lowerRaw = raw.toLowerCase();
    const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lowerRaw.includes(kw));
    if (matchedKeywords.length >= 2) {
      pushFinding({
        code: 'TEXT_SCAM_KEYWORDS',
        severity: 'medium',
        scoreImpact: Math.min(35, matchedKeywords.length * 10),
        category: 'local_heuristic',
        verified: false,
        evidence: matchedKeywords.slice(0, 6).join(', '),
        titleEn: 'Suspicious urgency or credential keywords in text',
        titleTa: 'உரையில் சந்தேகத்திற்குரிய அவசர அல்லது கடவுச்சொல் சொற்கள்',
        explanationEn:
          'Plain text inside this QR code contains multiple terms often associated with phishing or social-engineering lures.',
        explanationTa:
          'இந்த QR குறியீட்டில் உள்ள உரையில் மோசடி முயற்சிகளுடன் தொடர்புடைய பல சொற்கள் காணப்படுகின்றன.',
        recommendationEn: 'Treat unsolicited QR messages with caution and verify via an official channel.',
        recommendationTa: 'அதிகாரப்பூர்வ ஆதாரம் மூலம் இத்தகவலை உறுதிப்படுத்தவும்.',
      });
    } else {
      pushFinding({
        code: 'PLAIN_TEXT_PAYLOAD',
        severity: 'info',
        scoreImpact: 0,
        category: 'local_heuristic',
        verified: false,
        evidence: `${raw.length} characters`,
        titleEn: 'Plain text payload (no clickable web URL detected)',
        titleTa: 'சாதாரண உரை தரவு (இணைய முகவரி இல்லை)',
        explanationEn:
          'The QR code holds plain text instead of a web address. No direct navigation risk was found locally, though text can still contain social-engineering prompts.',
        explanationTa:
          'இந்த QR குறியீட்டில் இணைய முகவரிக்கு பதிலாக சாதாரண உரை உள்ளது. நேரடி இணைப்பு ஆபத்து இல்லை என்றாலும், உரையை கவனமாக படிக்கவும்.',
        recommendationEn: 'Review the text carefully before acting on any phone numbers or instructions.',
        recommendationTa: 'எந்தவொரு அறிவுறுத்தலையும் பின்பற்றும் முன் உரையை கவனமாக சரிபார்க்கவும்.',
      });
    }
  }

  // 3. Full URL threat intelligence checks
  if (structure.contentType === 'url' && structure.normalizedUrl && structure.domain) {
    const parsedUrl = new URL(structure.normalizedUrl);
    const host = structure.domain;
    const fullLower = structure.normalizedUrl.toLowerCase();
    const pathAndQueryLower = `${parsedUrl.pathname}${parsedUrl.search}`.toLowerCase();

    // Protocol check (HTTP vs HTTPS)
    if (structure.protocol === 'http:') {
      pushFinding({
        code: 'INSECURE_HTTP',
        severity: 'medium',
        scoreImpact: 32,
        category: 'local_heuristic',
        verified: false,
        evidence: 'http:// (unencrypted transport)',
        titleEn: 'Unencrypted HTTP protocol',
        titleTa: 'மறைகுறியாக்கப்படாத HTTP நெறிமுறை',
        explanationEn:
          'The link uses HTTP instead of HTTPS. Any data sent or viewed on this page travels in plaintext and can be intercepted or modified on public networks.',
        explanationTa:
          'இந்த இணைப்பு HTTPS-க்கு பதிலாக HTTP-ஐ பயன்படுத்துகிறது. இந்தப் பக்கத்தில் அனுப்பப்படும் தகவல்கள் மறைகுறியாக்கப்படாமல் இருப்பதால் இடைமறிக்கப்பட வாய்ப்புள்ளது.',
        recommendationEn: 'Never enter passwords, banking details, or personal data on HTTP websites.',
        recommendationTa: 'HTTP இணையதளங்களில் கடவுச்சொல் அல்லது வங்கி விவரங்களை ஒருபோதும் உள்ளிட வேண்டாம்.',
      });
    } else if (structure.protocol === 'https:') {
      pushFinding({
        code: 'HTTPS_INFO',
        severity: 'info',
        scoreImpact: 0,
        category: 'local_heuristic',
        verified: false,
        evidence: 'https:// (TLS encrypted — not proof of legitimacy)',
        titleEn: 'HTTPS encryption present (not proof of safety)',
        titleTa: 'HTTPS மறைகுறியாக்கம் உள்ளது (பாதுகாப்புக்கான முழு ஆதாரம் அல்ல)',
        explanationEn:
          'This URL uses HTTPS to encrypt transit, but many phishing websites also obtain free TLS certificates. Always evaluate the domain itself.',
        explanationTa:
          'இந்த முகவரி HTTPS மறைகுறியாக்கத்தைக் கொண்டுள்ளது; ஆனால் பல போலி இணையதளங்களும் HTTPS சான்றிதழ்களைப் பயன்படுத்துகின்றன. டொமைன் பெயரை கட்டாயம் சரிபார்க்கவும்.',
        recommendationEn: 'Verify the exact domain spelling before trusting the padlock icon.',
        recommendationTa: 'பூட்டுச் சின்னத்தை மட்டும் நம்பாமல் சரியான டொமைன் பெயரை சரிபார்க்கவும்.',
      });
    }

    // Embedded credentials (@)
    if (structure.hasCredentials || raw.includes('@') && raw.indexOf('@') < raw.indexOf('/', 8)) {
      pushFinding({
        code: 'EMBEDDED_CREDENTIALS',
        severity: 'critical',
        scoreImpact: 42,
        category: 'local_heuristic',
        verified: false,
        evidence: raw.split('/')[2] ?? raw.slice(0, 64),
        titleEn: 'Embedded credentials or @ symbol trick',
        titleTa: 'உட்பொதிக்கப்பட்ட சான்றுகள் அல்லது @ குறியீடு தந்திரம்',
        explanationEn:
          'URLs containing "@" before the path trick users into thinking the site belongs to the text before "@", while browsers actually navigate to the host after "@".',
        explanationTa:
          'இணைய முகவரியில் உள்ள "@" குறியீடு பயனர்களை ஏமாற்ற பயன்படுத்தப்படுகிறது; உலாவி உண்மையில் "@" குறியீட்டிற்கு பின்னால் உள்ள இணையதளத்திற்கே செல்லும்.',
        recommendationEn: 'Do not open this URL. Legitimate services rarely include credentials or "@" in QR links.',
        recommendationTa: 'இந்த இணைப்பைத் திறக்க வேண்டாம். நம்பகமான நிறுவனங்கள் இவ்வாறான இணைப்புகளை அனுப்புவதில்லை.',
      });
    }

    // IP-based URL
    if (structure.isIpBased) {
      pushFinding({
        code: 'IP_BASED_URL',
        severity: 'high',
        scoreImpact: 36,
        category: 'local_heuristic',
        verified: false,
        evidence: host,
        titleEn: 'Direct IP address used instead of domain name',
        titleTa: 'டொமைன் பெயருக்கு பதிலாக நேரடி IP முகவரி',
        explanationEn:
          'The destination points directly to a numeric IP address rather than a registered domain name. Attackers often do this to bypass domain-based filters and hide their identity.',
        explanationTa:
          'இந்த இணைப்பு பதிவுசெய்யப்பட்ட டொமைன் பெயருக்கு பதிலாக நேரடி IP முகவரிக்கு செல்கிறது. பாதுகாப்பு வடிப்பான்களைத் தவிர்க்க மோசடியாளர்கள் இதை பயன்படுத்துகின்றனர்.',
        recommendationEn: 'Avoid opening QR codes that resolve to bare IP addresses unless you manage that internal server.',
        recommendationTa: 'உங்கள் சொந்த சர்வர் இல்லாவிட்டால் நேரடி IP முகவரி இணைப்புகளைத் திறக்க வேண்டாம்.',
      });
    }

    // Punycode / IDN homograph attack
    if (structure.isPunycode) {
      pushFinding({
        code: 'PUNYCODE_HOMOGRAPH',
        severity: 'high',
        scoreImpact: 32,
        category: 'local_heuristic',
        verified: false,
        evidence: host,
        titleEn: 'Punycode or lookalike international characters',
        titleTa: 'பியூனிகோடு (Punycode) அல்லது ஒத்த எழுத்துத் தாக்குதல்',
        explanationEn:
          'This domain uses Punycode (xn--) or non-ASCII characters that can visually mimic letters from famous brands (homograph attack).',
        explanationTa:
          'இந்த டொமைனில் பிரபலமான நிறுவனங்களின் பெயர்களைப் போலவே தோற்றமளிக்கும் மாற்று எழுத்துக்கள் (Punycode) உள்ளன.',
        recommendationEn: 'Inspect the decoded ASCII domain carefully and navigate manually using a bookmark.',
        recommendationTa: 'உண்மையான டொமைன் பெயரை கவனமாக சரிபார்த்து அதிகாரப்பூர்வ முகவரியை நேரடியாக தட்டச்சு செய்யவும்.',
      });
    }

    // URL Shorteners
    if (structure.isShortener) {
      pushFinding({
        code: 'URL_SHORTENER',
        severity: 'medium',
        scoreImpact: 22,
        category: 'local_heuristic',
        verified: false,
        evidence: host,
        titleEn: 'URL shortening service obscures final destination',
        titleTa: 'குறுக்கப்பட்ட இணைய முகவரி உண்மையான இலக்கை மறைக்கிறது',
        explanationEn:
          'Shortened links conceal the real destination domain until clicked, which prevents users from inspecting where the QR code actually leads.',
        explanationTa:
          'குறுக்கப்பட்ட இணைப்புகள் உண்மையான இணையதள முகவரியை மறைப்பதால், அது எங்கு செல்கிறது என்பதை முன்கூட்டியே அறிய முடியாது.',
        recommendationEn: 'Use a safe link expander before visiting, or ask the sender for the full official URL.',
        recommendationTa: 'திறப்பதற்கு முன் முழு இணைய முகவரியை சரிபார்க்கவும்.',
      });
    }

    // Unusual port
    if (structure.port && structure.port !== '80' && structure.port !== '443') {
      pushFinding({
        code: 'UNUSUAL_PORT',
        severity: 'medium',
        scoreImpact: 18,
        category: 'local_heuristic',
        verified: false,
        evidence: `Port :${structure.port}`,
        titleEn: 'Non-standard network port specified',
        titleTa: 'வழக்கத்திற்கு மாறான நெட்வொர்க் போர்ட்',
        explanationEn: `Standard web traffic uses ports 80 or 443. Connecting to port ${structure.port} may lead to an unmanaged server, testing panel, or malicious payload host.`,
        explanationTa: `சாதாரண இணையதளங்கள் 80 அல்லது 443 போர்ட்களை மட்டுமே பயன்படுத்தும். போர்ட் ${structure.port} சந்தேகத்திற்குரிய சர்வரைக் குறிக்கலாம்.`,
        recommendationEn: 'Avoid entering sensitive information on websites running on unusual port numbers.',
        recommendationTa: 'வழக்கத்திற்கு மாறான போர்ட் எண்கள் கொண்ட இணையதளங்களில் தனிப்பட்ட தரவை உள்ளிட வேண்டாம்.',
      });
    }

    // URL Length
    if (structure.urlLength > 200) {
      pushFinding({
        code: 'EXCESSIVE_URL_LENGTH',
        severity: 'high',
        scoreImpact: 24,
        category: 'local_heuristic',
        verified: false,
        evidence: `${structure.urlLength} characters`,
        titleEn: 'Extremely long URL structure',
        titleTa: 'மிக நீளமான இணைய முகவரி அமைப்பு',
        explanationEn:
          'Excessively long URLs are commonly used in phishing campaigns to push the real domain out of view and hide tracking or redirect payloads.',
        explanationTa:
          'மிக நீளமான இணைய முகவரிகள் உண்மையான டொமைன் பெயரை மறைக்கவும், திசைதிருப்பல் தரவுகளை ஒளிக்கவும் மோசடியில் பயன்படுத்தப்படுகின்றன.',
        recommendationEn: 'Inspect the base domain segment carefully before trusting this link.',
        recommendationTa: 'இந்த இணைப்பின் அடிப்படை டொமைன் பகுதியை கவனமாக ஆய்வு செய்யவும்.',
      });
    } else if (structure.urlLength > 100) {
      pushFinding({
        code: 'LONG_URL',
        severity: 'low',
        scoreImpact: 12,
        category: 'local_heuristic',
        verified: false,
        evidence: `${structure.urlLength} characters`,
        titleEn: 'Unusually long URL',
        titleTa: 'வழக்கத்தை விட நீளமான இணைய முகவரி',
        explanationEn:
          'The URL exceeds 100 characters, which can obscure query parameters and make manual verification harder on mobile screens.',
        explanationTa:
          'இந்த இணைய முகவரி 100 எழுத்துக்களுக்கு மேல் உள்ளதால், மொபைல் திரையில் உண்மையான முகவரியை சரிபார்ப்பது கடினம்.',
        recommendationEn: 'Double-check query parameters for unexpected redirects or tokens.',
        recommendationTa: 'இணைப்பில் உள்ள கூடுதல் அளவுருக்களை சரிபார்க்கவும்.',
      });
    }

    // Subdomain depth & brand in subdomain
    const domainLabels = host.split('.').filter(Boolean);
    const rootDomain = domainLabels.length >= 2 ? domainLabels.slice(-2).join('.') : host;
    const subdomainPart = domainLabels.length > 2 ? domainLabels.slice(0, -2).join('.') : '';

    if (structure.subdomainDepth >= 3) {
      pushFinding({
        code: 'DEEP_SUBDOMAINS',
        severity: structure.subdomainDepth >= 4 ? 'high' : 'medium',
        scoreImpact: structure.subdomainDepth >= 4 ? 24 : 15,
        category: 'local_heuristic',
        verified: false,
        evidence: `${structure.subdomainDepth} subdomain levels (${host})`,
        titleEn: 'Suspicious nested subdomain structure',
        titleTa: 'சந்தேகத்திற்குரிய பல அடுக்கு துணை டொமைன் அமைப்பு',
        explanationEn:
          'The URL chains multiple subdomains together, a frequent tactic to make an attacker-controlled domain look like a trusted organization.',
        explanationTa:
          'இந்த இணைப்பு பல துணை டொமைன்களைக் கொண்டுள்ளது. இது போலியான இணையதளத்தை நம்பகமானது போல் காட்ட பயன்படுத்தப்படும் உத்தியாகும்.',
        recommendationEn: `Focus strictly on the true root domain ("${rootDomain}") rather than earlier words.`,
        recommendationTa: `முன்னால் உள்ள சொற்களைப் புறக்கணித்து, உண்மையான அடிப்படை டொமைனை ("${rootDomain}") மட்டுமே சரிபார்க்கவும்.`,
      });
    }

    // Brand impersonation check
    let matchedBrand: { name: string; domain: string; evidence: string } | null = null;
    for (const brand of TARGET_BRANDS) {
      const brandKey = brand.name.toLowerCase().replace(/\s+/g, '').replace('bank', '');
      const officialSuffix = `.${brand.domain}`;
      const isOfficial = host === brand.domain || host.endsWith(officialSuffix);
      if (isOfficial) continue;

      if (subdomainPart.includes(brandKey) || subdomainPart.includes(brand.domain.split('.')[0])) {
        matchedBrand = { name: brand.name, domain: brand.domain, evidence: `${subdomainPart} -> ${rootDomain}` };
        break;
      }
      const matchedLookalike = brand.lookalikes.find((l) => host.includes(l.toLowerCase()));
      if (matchedLookalike) {
        matchedBrand = { name: brand.name, domain: brand.domain, evidence: `${matchedLookalike} inside ${host}` };
        break;
      }
      if (rootDomain.includes(brandKey) && rootDomain !== brand.domain) {
        matchedBrand = { name: brand.name, domain: brand.domain, evidence: `${rootDomain} ≠ ${brand.domain}` };
        break;
      }
    }

    if (matchedBrand) {
      pushFinding({
        code: 'BRAND_IMPERSONATION',
        severity: 'critical',
        scoreImpact: 36,
        category: 'local_heuristic',
        verified: false,
        evidence: matchedBrand.evidence,
        titleEn: `Possible ${matchedBrand.name} brand impersonation`,
        titleTa: `${matchedBrand.name} நிறுவனத்தைப் போல் ஆள்மாறாட்டம் செய்யும் வாய்ப்பு`,
        explanationEn: `This domain resembles or embeds the name of ${matchedBrand.name}, yet does not match its official domain (${matchedBrand.domain}).`,
        explanationTa: `இந்த டொமைன் ${matchedBrand.name} பெயரைப் பயன்படுத்துகிறது, ஆனால் அதன் அதிகாரப்பூர்வ டொமைன் (${matchedBrand.domain}) உடன் பொருந்தவில்லை.`,
        recommendationEn: `Navigate directly to ${matchedBrand.domain} by typing it manually instead of scanning this QR code.`,
        recommendationTa: `இந்த QR இணைப்பைத் தவிர்த்து, ${matchedBrand.domain} முகவரியை நேரடியாக உலாவியில் தட்டச்சு செய்யவும்.`,
      });
    }

    // Suspicious keywords check
    const foundKeywords = Array.from(
      new Set(SUSPICIOUS_KEYWORDS.filter((kw) => fullLower.includes(kw))),
    );
    if (foundKeywords.length > 0) {
      const impact = Math.min(28, 8 + foundKeywords.length * 6);
      pushFinding({
        code: 'SUSPICIOUS_KEYWORDS',
        severity: foundKeywords.length >= 3 ? 'high' : 'medium',
        scoreImpact: impact,
        category: 'local_heuristic',
        verified: false,
        evidence: foundKeywords.slice(0, 6).join(', '),
        titleEn: 'Suspicious phishing-related keywords detected',
        titleTa: 'ஃபிஷிங் தொடர்பான சந்தேகத்திற்குரிய சொற்கள் கண்டறியப்பட்டன',
        explanationEn:
          'The URL contains high-pressure or account-related keywords commonly used in credential harvesting and payment scams.',
        explanationTa:
          'கடவுச்சொல் திருட்டு மற்றும் பண மோசடி இணைப்புகளில் பொதுவாகப் பயன்படுத்தப்படும் சொற்கள் இந்த URL-ல் உள்ளன.',
        recommendationEn: 'Be wary of QR links urging immediate verification, refunds, OTPs, or prize claims.',
        recommendationTa: 'உடனடி சரிபார்ப்பு, OTP அல்லது பரிசுகளைக் கோரும் இணைப்புகளை எச்சரிக்கையுடன் அணுகவும்.',
      });
    }

    // Redirection indicators
    const redirectHit: string[] = [];
    for (const [paramKey, paramValue] of parsedUrl.searchParams.entries()) {
      const k = paramKey.toLowerCase();
      const v = paramValue.toLowerCase();
      if (
        REDIRECT_PARAMS.has(k) &&
        (v.startsWith('http://') || v.startsWith('https://') || v.startsWith('//') || v.includes('%2f%2f'))
      ) {
        redirectHit.push(`${paramKey}=${paramValue.slice(0, 40)}`);
      }
    }
    if (parsedUrl.pathname.includes('//')) {
      redirectHit.push('double-slash in path (//)');
    }
    if (redirectHit.length > 0) {
      pushFinding({
        code: 'URL_REDIRECT_PATTERN',
        severity: 'high',
        scoreImpact: 22,
        category: 'local_heuristic',
        verified: false,
        evidence: redirectHit.join('; '),
        titleEn: 'Open redirection pattern in URL',
        titleTa: 'URL-ல் திறந்த திசைதிருப்பல் (Open Redirect) அமைப்பு',
        explanationEn:
          'Query parameters or double slashes indicate this link may bounce your browser to a second hidden destination after loading.',
        explanationTa:
          'இந்த இணைப்பில் உள்ள அளவுருக்கள் உங்கள் உலாவியை மறைமுகமாக வேறொரு இணையதளத்திற்கு திசைதிருப்பக்கூடும்.',
        recommendationEn: 'Do not follow redirect chains originating from untrusted QR codes.',
        recommendationTa: 'நம்பகமற்ற QR குறியீடுகளில் இருந்து வரும் திசைதிருப்பல் இணைப்புகளைத் தொடர வேண்டாம்.',
      });
    }

    // Risky TLD / domain structure
    const tld = domainLabels[domainLabels.length - 1] ?? '';
    const domainBody = domainLabels.slice(0, -1).join('.');
    const hyphenCount = (host.match(/-/g) ?? []).length;
    const digitCount = (domainBody.match(/\d/g) ?? []).length;
    const entropy = calculateEntropy(domainLabels.length >= 2 ? domainLabels[domainLabels.length - 2] : host);

    if (!structure.isIpBased && RISKY_TLDS.has(tld)) {
      pushFinding({
        code: 'RISKY_TLD',
        severity: foundKeywords.length > 0 ? 'high' : 'low',
        scoreImpact: foundKeywords.length > 0 ? 18 : 10,
        category: 'local_heuristic',
        verified: false,
        evidence: `.${tld}`,
        titleEn: `High-abuse top-level domain (.${tld})`,
        titleTa: `அதிகமாக தவறாகப் பயன்படுத்தப்படும் டொமைன் முடிவு (.${tld})`,
        explanationEn:
          'This domain extension is frequently used for disposable phishing campaigns because registration is free or low-cost.',
        explanationTa:
          'இந்த டொமைன் முடிவு குறைந்த செலவில் கிடைப்பதால், தற்காலிக மோசடி இணையதளங்களில் அதிகமாக பயன்படுத்தப்படுகிறது.',
        recommendationEn: 'Verify the sender and check whether the real organization uses a more established domain.',
        recommendationTa: 'உண்மையான நிறுவனம் இதே டொமைனை பயன்படுத்துகிறதா என்பதை உறுதிப்படுத்தவும்.',
      });
    }

    if (!structure.isIpBased && (hyphenCount >= 3 || (domainBody.length > 0 && digitCount / domainBody.length >= 0.4 && digitCount >= 3) || entropy > 3.9 && domainLabels[domainLabels.length - 2].length >= 12)) {
      pushFinding({
        code: 'SUSPICIOUS_DOMAIN_STRUCTURE',
        severity: 'medium',
        scoreImpact: 14,
        category: 'local_heuristic',
        verified: false,
        evidence: `hyphens=${hyphenCount}, digits=${digitCount}, entropy=${entropy.toFixed(2)}`,
        titleEn: 'Irregular or algorithmically generated domain structure',
        titleTa: 'ஒழுங்கற்ற அல்லது தானியங்கியாக உருவாக்கப்பட்ட டொமைன் அமைப்பு',
        explanationEn:
          'Excessive hyphens, dense digits, or high character randomness often signal throwaway phishing domains.',
        explanationTa:
          'அதிகப்படியான கோடுகள் (-), எண்கள் அல்லது சீரற்ற எழுத்துக்கள் தற்காலிக மோசடி டொமைன்களைக் குறிக்கலாம்.',
        recommendationEn: 'Compare the domain against official company communications before proceeding.',
        recommendationTa: 'தொடர்வதற்கு முன் அதிகாரப்பூர்வ தொடர்புடன் டொமைன் பெயரை ஒப்பிடவும்.',
      });
    }

    // Dangerous executable downloads
    const dangerousExt = DANGEROUS_EXTENSIONS.find((ext) => pathAndQueryLower.endsWith(ext) || pathAndQueryLower.includes(`${ext}?`));
    if (dangerousExt) {
      pushFinding({
        code: 'DANGEROUS_DOWNLOAD',
        severity: 'high',
        scoreImpact: 28,
        category: 'local_heuristic',
        verified: false,
        evidence: dangerousExt,
        titleEn: `Direct executable or installer file (${dangerousExt})`,
        titleTa: `நேரடி இயங்கக்கூடிய கோப்பு பதிவிறக்கம் (${dangerousExt})`,
        explanationEn:
          'This URL appears to download an installable package or script directly, bypassing official app stores and security screening.',
        explanationTa:
          'இந்த இணைப்பு அதிகாரப்பூர்வ ஆப் ஸ்டோரைத் தவிர்த்து நேரடியாக கோப்பைப் பதிவிறக்க முயற்சிக்கிறது.',
        recommendationEn: 'Only install apps from official stores such as Google Play or the Apple App Store.',
        recommendationTa: 'அதிகாரப்பூர்வ ஆப் ஸ்டோர்களில் இருந்து மட்டுமே செயலிகளைப் பதிவிறக்கவும்.',
      });
    }
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(score)));
  const riskLevel = classifyRiskLevel(clampedScore);

  return {
    structure,
    findings,
    riskScore: clampedScore,
    riskLevel,
  };
}

export interface SampleTestCase {
  id: string;
  titleEn: string;
  titleTa: string;
  descriptionEn: string;
  descriptionTa: string;
  payload: string;
  expectedRisk: RiskLevel | 'INVALID';
  isInvalidImage?: boolean;
}

export const SAMPLE_TEST_CASES: SampleTestCase[] = [
  {
    id: 'normal-https',
    titleEn: 'Normal HTTPS URL',
    titleTa: 'சாதாரண HTTPS இணைய முகவரி',
    descriptionEn: 'Standard university documentation portal over HTTPS.',
    descriptionTa: 'HTTPS மூலம் செயல்படும் சாதாரண ஆவண இணையதளம்.',
    payload: 'https://www.wikipedia.org/wiki/QR_code',
    expectedRisk: 'LOW RISK',
  },
  {
    id: 'http-insecure',
    titleEn: 'Unencrypted HTTP URL',
    titleTa: 'மறைகுறியாக்கப்படாத HTTP முகவரி',
    descriptionEn: 'Plaintext HTTP portal requesting account access.',
    descriptionTa: 'மறைகுறியாக்கப்படாத HTTP முகவரி (தரவு இடைமறிப்பு அபாயம்).',
    payload: 'http://example-portal-demo.info/member-area',
    expectedRisk: 'SUSPICIOUS',
  },
  {
    id: 'long-suspicious',
    titleEn: 'Long Suspicious Phishing URL',
    titleTa: 'நீளமான சந்தேகத்திற்குரிய ஃபிஷிங் URL',
    descriptionEn: 'Deep subdomains, redirect parameter, and urgent verification keywords.',
    descriptionTa: 'பல அடுக்கு துணை டொமைன்கள், திசைதிருப்பல் மற்றும் அவசர சொற்கள்.',
    payload:
      'https://paypal.com.secure-account-update-check.verify-session.xyz/webscr/login/confirm?redirect=https://evil-destination.example/steal&urgent=1&token=984375983475983475983475983475',
    expectedRisk: 'HIGH RISK',
  },
  {
    id: 'ip-based',
    titleEn: 'IP-Based URL with Unusual Port',
    titleTa: 'IP முகவரி மற்றும் வழக்கத்திற்கு மாறான போர்ட்',
    descriptionEn: 'Direct IPv4 host serving a simulated login script on port 8080.',
    descriptionTa: 'டொமைன் பெயர் இல்லாமல் 8080 போர்ட்டில் இயங்கும் IPv4 முகவரி.',
    payload: 'http://198.51.100.42:8080/banking/login/verify.apk',
    expectedRisk: 'HIGH RISK',
  },
  {
    id: 'suspicious-keyword',
    titleEn: 'Suspicious Keyword & Impersonation',
    titleTa: 'சந்தேகத்திற்குரிய சொற்கள் மற்றும் ஆள்மாறாட்டம்',
    descriptionEn: 'Lookalike banking domain targeting KYC & OTP verification.',
    descriptionTa: 'KYC மற்றும் OTP சரிபார்ப்பை இலக்காகக் கொண்ட போலி வங்கி டொமைன்.',
    payload: 'https://hdfc-kyc-urgent-verify.top/account/otp-confirm/reward',
    expectedRisk: 'HIGH RISK',
  },
  {
    id: 'url-shortener',
    titleEn: 'URL Shortener',
    titleTa: 'குறுக்கப்பட்ட இணைய முகவரி',
    descriptionEn: 'Shortened link masking the final destination domain.',
    descriptionTa: 'உண்மையான இலக்கு டொமைனை மறைக்கும் குறுக்கப்பட்ட இணைப்பு.',
    payload: 'https://bit.ly/3xDemoCheck',
    expectedRisk: 'LOW RISK',
  },
  {
    id: 'invalid-qr',
    titleEn: 'Invalid / Corrupted QR Image',
    titleTa: 'தவறான / சேதமடைந்த QR படம்',
    descriptionEn: 'Synthetic noisy image without valid QR finder patterns.',
    descriptionTa: 'QR வடிவமைப்பு இல்லாத சோதனைப் படம் — பிழை கையாளுதலை சோதிக்க.',
    payload: '',
    expectedRisk: 'INVALID',
    isInvalidImage: true,
  },
];
