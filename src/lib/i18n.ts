import type { Language, PageId, RiskLevel, VerificationStatus } from '../shared/types';

export interface Translations {
  brandName: string;
  tagline: string;
  nav: Record<PageId, string>;
  welcomeTitle: string;
  welcomeSubtitle: string;
  startScan: string;
  viewHistory: string;
  stats: {
    totalScanned: string;
    lowRisk: string;
    suspicious: string;
    highRisk: string;
    avgScore: string;
    monitoringStatus: string;
    monitoringLocal: string;
    monitoringHybrid: string;
    simulatedNote: string;
  };
  charts: {
    activityTitle: string;
    activitySubtitle: string;
    riskDistTitle: string;
    topIndicatorsTitle: string;
    recentTitle: string;
    noData: string;
  };
  scanner: {
    title: string;
    subtitle: string;
    tabUpload: string;
    tabCamera: string;
    tabManual: string;
    tabSamples: string;
    uploadDrop: string;
    uploadHint: string;
    selectFile: string;
    startCamera: string;
    stopCamera: string;
    cameraPrompt: string;
    cameraError: string;
    manualLabel: string;
    manualPlaceholder: string;
    analyzePayload: string;
    analyzingTitle: string;
    analyzingSubtitle: string;
    extractedTitle: string;
    neverAutoOpen: string;
    copyDefanged: string;
    copyRaw: string;
    openAnalysis: string;
    sampleWarning: string;
    runSample: string;
    downloadSampleQr: string;
    decodeError: string;
    invalidFile: string;
  };
  analysis: {
    title: string;
    shadowTrace: string;
    whyDangerous: string;
    emptyTitle: string;
    emptySubtitle: string;
    goToScanner: string;
    riskScore: string;
    destinationUrl: string;
    domainName: string;
    protocol: string;
    contentType: string;
    urlLength: string;
    subdomains: string;
    port: string;
    pathLabel: string;
    verificationLabel: string;
    localHeuristics: string;
    externalIntel: string;
    verifiedMalicious: string;
    unverifiedSuspicious: string;
    noSafetyGuarantee: string;
    aiSummaryTitle: string;
    generateAiSummary: string;
    generatingAi: string;
    noFindings: string;
    evidence: string;
    recommendation: string;
    simulatedBadge: string;
    downloadPdf: string;
    downloadTxt: string;
    backToHistory: string;
  };
  history: {
    title: string;
    subtitle: string;
    searchPlaceholder: string;
    filterAll: string;
    exportCsv: string;
    clearAll: string;
    confirmClearTitle: string;
    confirmClearBody: string;
    confirmDeleteTitle: string;
    confirmDeleteBody: string;
    cancel: string;
    confirm: string;
    emptyTitle: string;
    emptySubtitle: string;
    colId: string;
    colTarget: string;
    colDate: string;
    colScore: string;
    colLevel: string;
    colActions: string;
    viewReport: string;
    deleteRecord: string;
  };
  reports: {
    title: string;
    subtitle: string;
    exportHistoryCsv: string;
    selectScan: string;
    pdfCardTitle: string;
    pdfCardDesc: string;
    txtCardTitle: string;
    txtCardDesc: string;
    csvCardTitle: string;
    csvCardDesc: string;
    previewTitle: string;
    downloadPdfBtn: string;
    downloadTxtBtn: string;
    downloadCsvBtn: string;
    noScansTitle: string;
  };
  about: {
    title: string;
    subtitle: string;
    missionTitle: string;
    missionBody: string;
    architectureTitle: string;
    ethicsTitle: string;
    ethicsBody: string;
    techStackTitle: string;
  };
  settings: {
    title: string;
    subtitle: string;
    languageTitle: string;
    languageDesc: string;
    externalIntelTitle: string;
    externalIntelDesc: string;
    animationsTitle: string;
    animationsDesc: string;
    integrationsTitle: string;
    integrationsDesc: string;
    configured: string;
    notConfigured: string;
    databaseTitle: string;
    saveSuccess: string;
  };
  common: {
    english: string;
    tamil: string;
    simulatedLabel: string;
    realScanLabel: string;
    copied: string;
    riskLabels: Record<RiskLevel, string>;
    verificationLabels: Record<VerificationStatus, string>;
  };
}

const en: Translations = {
  brandName: 'QR SHADOW',
  tagline: 'SCAN BEYOND THE CODE. DETECT BEYOND THE THREAT.',
  nav: {
    dashboard: 'Home Dashboard',
    scanner: 'QR Code Scanner',
    analysis: 'Threat Analysis',
    history: 'Scan History',
    reports: 'Security Reports',
    about: 'About Project',
    settings: 'Settings',
  },
  welcomeTitle: 'Threat Intelligence Laboratory',
  welcomeSubtitle:
    'Decode, inspect, and score QR code destinations safely without ever opening an untrusted link.',
  startScan: 'Scan QR Code',
  viewHistory: 'View History',
  stats: {
    totalScanned: 'Total QR Codes Scanned',
    lowRisk: 'Low Risk (0–29)',
    suspicious: 'Suspicious (30–59)',
    highRisk: 'High Risk (60–100)',
    avgScore: 'Average Risk Score',
    monitoringStatus: 'Detection Engine',
    monitoringLocal: 'Local Heuristics Ready',
    monitoringHybrid: 'Local + External Feeds',
    simulatedNote: 'Includes simulated demo records for showcase',
  },
  charts: {
    activityTitle: '7-Day Scan Activity',
    activitySubtitle: 'Breakdown by risk classification over recent days',
    riskDistTitle: 'Risk Classification Mix',
    topIndicatorsTitle: 'Most Frequent Threat Indicators',
    recentTitle: 'Recent Scan Activity',
    noData: 'No scan records recorded yet. Scan a QR code to populate telemetry.',
  },
  scanner: {
    title: 'QR Code Scanner',
    subtitle: 'Upload an image, scan live with your camera, inspect a URL manually, or run labeled sample tests.',
    tabUpload: 'Image Upload',
    tabCamera: 'Live Camera',
    tabManual: 'Manual Payload',
    tabSamples: 'Testing Lab',
    uploadDrop: 'Drop a QR code image here or browse from device',
    uploadHint: 'Supports PNG, JPG, JPEG, and WEBP up to 10 MB. Decoded securely in memory.',
    selectFile: 'Choose Image',
    startCamera: 'Start Camera',
    stopCamera: 'Stop Camera',
    cameraPrompt: 'Position a QR code inside the reticle. Camera stops automatically after decoding.',
    cameraError: 'Camera access was denied or no camera device is available on this browser.',
    manualLabel: 'Paste URL or QR text payload to inspect safely',
    manualPlaceholder: 'https://example.com/login or WIFI:T:WPA;S:Lab;P:secret;;',
    analyzePayload: 'Analyze Safely',
    analyzingTitle: 'Running Shadow Trace Forensics',
    analyzingSubtitle: 'Evaluating URL structure, brand impersonation, phishing heuristics, and configured feeds...',
    extractedTitle: 'Extracted Payload (Never Opened Automatically)',
    neverAutoOpen: 'QR SHADOW never automatically navigates to scanned URLs.',
    copyDefanged: 'Copy Defanged URL',
    copyRaw: 'Copy Raw Text',
    openAnalysis: 'Open Shadow Trace',
    sampleWarning:
      'Simulated Academic Test Cases: These payloads are intentionally labeled as simulated demonstrations and are not presented as real-world verified threat intelligence.',
    runSample: 'Run Test',
    downloadSampleQr: 'Save QR PNG',
    decodeError: 'No valid QR code pattern was detected in this image. Try a clearer, well-lit image.',
    invalidFile: 'Unsupported file format or size. Upload PNG, JPG, JPEG, or WEBP under 10 MB.',
  },
  analysis: {
    title: 'Threat Analysis',
    shadowTrace: 'Shadow Trace Forensics',
    whyDangerous: 'Why Is It Dangerous?',
    emptyTitle: 'No Scan Selected',
    emptySubtitle: 'Scan a QR code or pick a previous record from Scan History to open its forensic Shadow Trace report.',
    goToScanner: 'Go to QR Scanner',
    riskScore: 'Risk Score',
    destinationUrl: 'Extracted Destination',
    domainName: 'Domain Name',
    protocol: 'Protocol',
    contentType: 'Payload Type',
    urlLength: 'Payload Length',
    subdomains: 'Subdomain Depth',
    port: 'Port',
    pathLabel: 'Path',
    verificationLabel: 'Verification State',
    localHeuristics: 'Local Heuristic Analysis',
    externalIntel: 'External Threat Intelligence',
    verifiedMalicious: 'Verified Malicious',
    unverifiedSuspicious: 'Unverified Suspicious',
    noSafetyGuarantee:
      'Important: A low score or zero matches from threat feeds never guarantees a URL is completely safe. Always confirm the sender and exact domain.',
    aiSummaryTitle: 'AI Forensic Brief',
    generateAiSummary: 'Generate AI Brief',
    generatingAi: 'Generating brief...',
    noFindings: 'No suspicious heuristic patterns were triggered. Still verify the source before opening.',
    evidence: 'Evidence',
    recommendation: 'Recommendation',
    simulatedBadge: 'Simulated Sample',
    downloadPdf: 'Download PDF',
    downloadTxt: 'Download TXT',
    backToHistory: 'Scan History',
  },
  history: {
    title: 'Scan History',
    subtitle: 'Persistent SQLite forensic log of all analyzed QR codes and simulated test cases.',
    searchPlaceholder: 'Search by Scan ID, domain, or URL...',
    filterAll: 'All Levels',
    exportCsv: 'Export CSV',
    clearAll: 'Clear History',
    confirmClearTitle: 'Clear All Scan History?',
    confirmClearBody: 'This permanently removes every scan record stored in the local SQLite database.',
    confirmDeleteTitle: 'Delete Scan Record?',
    confirmDeleteBody: 'This permanently removes the selected record from the database.',
    cancel: 'Cancel',
    confirm: 'Delete',
    emptyTitle: 'Scan History Is Empty',
    emptySubtitle: 'Run a QR image scan, camera scan, or sample test to start recording history.',
    colId: 'Scan ID',
    colTarget: 'Extracted Destination',
    colDate: 'Date & Time',
    colScore: 'Score',
    colLevel: 'Classification',
    colActions: 'Actions',
    viewReport: 'Inspect',
    deleteRecord: 'Delete',
  },
  reports: {
    title: 'Security Reports',
    subtitle: 'Generate branded PDF and TXT forensic reports or export the entire SQLite scan archive to CSV.',
    exportHistoryCsv: 'Export Full CSV',
    selectScan: 'Select Scan Record',
    pdfCardTitle: 'PDF Forensic Report',
    pdfCardDesc: 'Formatted report with QR SHADOW branding, risk score, Shadow Trace details, indicators, and bilingual support.',
    txtCardTitle: 'Plain-Text Report (.TXT)',
    txtCardDesc: 'Portable audit log suitable for academic submission, email sharing, or incident ticket attachments.',
    csvCardTitle: 'History Export (.CSV)',
    csvCardDesc: 'Spreadsheet-ready export of every persisted scan record with formula-injection safeguards.',
    previewTitle: 'Report Content Preview',
    downloadPdfBtn: 'Download PDF',
    downloadTxtBtn: 'Download TXT',
    downloadCsvBtn: 'Download CSV',
    noScansTitle: 'No scans available yet. Scan a QR code first to generate reports.',
  },
  about: {
    title: 'About QR SHADOW',
    subtitle: 'Final-year cybersecurity engineering project for safe QR decoding and multi-layer phishing forensics.',
    missionTitle: 'Project Mission',
    missionBody:
      'Quishing (QR-code phishing) bypasses traditional email gateways by hiding malicious URLs inside images. QR SHADOW decodes QR payloads without opening them, dissects URL anatomy through Shadow Trace, combines local heuristic scoring with server-side threat intelligence feeds, and translates technical indicators into simple English and Tamil guidance.',
    architectureTitle: 'Defense-in-Depth Architecture',
    ethicsTitle: 'Responsible Security Disclosure',
    ethicsBody:
      'QR SHADOW never visits scanned URLs from the browser or backend server. External threat intelligence checks are only dispatched to hardcoded allowlisted APIs when server-side keys are configured, and local heuristic scores never claim guaranteed safety.',
    techStackTitle: 'Core Stack',
  },
  settings: {
    title: 'Settings',
    subtitle: 'Configure bilingual explanations, external lookup behavior, animations, and review server integration readiness.',
    languageTitle: 'Interface & Explanation Language',
    languageDesc: 'Switch threat explanations, recommendations, and UI labels between English and Tamil.',
    externalIntelTitle: 'External Threat Intelligence Lookups',
    externalIntelDesc: 'Allow the backend to query configured external feeds (Google Safe Browsing, VirusTotal, URLhaus) on real scans.',
    animationsTitle: 'Visual Motion & Ambient Canvas',
    animationsDesc: 'Enable subtle particle background and animated scanner reticle lines.',
    integrationsTitle: 'Backend Threat Feed Status',
    integrationsDesc: 'API credentials are kept exclusively in backend environment variables (never exposed to browser code).',
    configured: 'Configured on server',
    notConfigured: 'Not configured (Local fallback active)',
    databaseTitle: 'Persistent Database',
    saveSuccess: 'Preferences saved.',
  },
  common: {
    english: 'English',
    tamil: 'தமிழ்',
    simulatedLabel: 'Simulated Sample',
    realScanLabel: 'Real Scan',
    copied: 'Copied to clipboard safely.',
    riskLabels: {
      'LOW RISK': 'LOW RISK',
      SUSPICIOUS: 'SUSPICIOUS',
      'HIGH RISK': 'HIGH RISK',
    },
    verificationLabels: {
      local_only: 'Local Heuristics Only',
      external_checked: 'External Feeds Checked',
      verified_malicious: 'Verified Malicious',
      unverified_suspicious: 'Unverified Suspicious',
    },
  },
};

const ta: Translations = {
  brandName: 'QR SHADOW',
  tagline: 'குறியீட்டைத் தாண்டி ஸ்கேன் செய்யுங்கள். அச்சுறுத்தலைத் தாண்டி கண்டறியுங்கள்.',
  nav: {
    dashboard: 'முகப்பு கட்டுப்பாட்டகம்',
    scanner: 'QR குறியீடு ஸ்கேனர்',
    analysis: 'அச்சுறுத்தல் பகுப்பாய்வு',
    history: 'ஸ்கேன் வரலாறு',
    reports: 'பாதுகாப்பு அறிக்கைகள்',
    about: 'திட்டம் பற்றி',
    settings: 'அமைப்புகள்',
  },
  welcomeTitle: 'அச்சுறுத்தல் நுண்ணறிவு ஆய்வகம்',
  welcomeSubtitle:
    'நம்பகமற்ற இணைப்புகளைத் திறக்காமல் QR குறியீடுகளை பாதுகாப்பாகப் படித்து, ஆய்வு செய்து, ஆபத்து மதிப்பெண்ணை கணக்கிடுங்கள்.',
  startScan: 'QR ஸ்கேன் செய்',
  viewHistory: 'வரலாற்றைக் காண்க',
  stats: {
    totalScanned: 'மொத்த QR ஸ்கேன்கள்',
    lowRisk: 'குறைந்த ஆபத்து (0–29)',
    suspicious: 'சந்தேகம் (30–59)',
    highRisk: 'அதிக ஆபத்து (60–100)',
    avgScore: 'சராசரி ஆபத்து மதிப்பெண்',
    monitoringStatus: 'கண்டறிதல் நிலை',
    monitoringLocal: 'உள்ளூர் பகுப்பாய்வு தயார்',
    monitoringHybrid: 'உள்ளூர் + வெளிப்புற சோதனை',
    simulatedNote: 'செயல்விளக்கத்திற்கான மாதிரி பதிவுகள் உள்ளன',
  },
  charts: {
    activityTitle: '7-நாள் ஸ்கேன் செயல்பாடு',
    activitySubtitle: 'சமீபத்திய நாட்களின் ஆபத்து வகைப்பாடு',
    riskDistTitle: 'ஆபத்து வகைப்பாடு விகிதம்',
    topIndicatorsTitle: 'அதிகமாக கண்டறியப்பட்ட குறியீடுகள்',
    recentTitle: 'சமீபத்திய ஸ்கேன் பதிவுகள்',
    noData: 'இன்னும் ஸ்கேன் பதிவுகள் இல்லை. முதலில் ஒரு QR குறியீட்டை ஸ்கேன் செய்யவும்.',
  },
  scanner: {
    title: 'QR குறியீடு ஸ்கேனர்',
    subtitle: 'படத்தை பதிவேற்றவும், கேமரா மூலம் நேரடியாக ஸ்கேன் செய்யவும், அல்லது மாதிரி சோதனைகளை இயக்கவும்.',
    tabUpload: 'படப் பதிவேற்றம்',
    tabCamera: 'நேரடி கேமரா',
    tabManual: 'கைமுறை ஆய்வு',
    tabSamples: 'சோதனை ஆய்வகம்',
    uploadDrop: 'QR குறியீடு படத்தை இங்கே இழுத்துப் போடவும் அல்லது தேர்ந்தெடுக்கவும்',
    uploadHint: 'PNG, JPG, JPEG, WEBP (அதிகபட்சம் 10 MB). நினைவகத்தில் பாதுகாப்பாகப் படிக்கப்படும்.',
    selectFile: 'படத்தைத் தேர்ந்தெடு',
    startCamera: 'கேமராவைத் தொடங்கு',
    stopCamera: 'கேமராவை நிறுத்து',
    cameraPrompt: 'QR குறியீட்டை சட்டத்திற்குள் வைக்கவும். படித்ததும் கேமரா தானாகவே நின்றுவிடும்.',
    cameraError: 'கேமரா அனுமதி மறுக்கப்பட்டது அல்லது கேமரா சாதனம் கிடைக்கவில்லை.',
    manualLabel: 'பாதுகாப்பாக ஆய்வு செய்ய URL அல்லது உரையை உள்ளிடவும்',
    manualPlaceholder: 'https://example.com/login அல்லது WIFI:T:WPA;S:Lab;P:secret;;',
    analyzePayload: 'பாதுகாப்பாக பகுப்பாய்வு செய்',
    analyzingTitle: 'Shadow Trace தடயவியல் ஆய்வு நடக்கிறது',
    analyzingSubtitle: 'URL அமைப்பு, ஆள்மாறாட்டம், ஃபிஷிங் அறிகுறிகள் மற்றும் வெளிப்புற தகவல்கள் சரிபார்க்கப்படுகின்றன...',
    extractedTitle: 'பிரித்தெடுக்கப்பட்ட தகவல் (தானாகத் திறக்கப்படாது)',
    neverAutoOpen: 'QR SHADOW ஸ்கேன் செய்யப்பட்ட இணைப்புகளை ஒருபோதும் தானாகத் திறக்காது.',
    copyDefanged: 'பாதுகாப்பான URL நகலெடு',
    copyRaw: 'மூல உரையை நகலெடு',
    openAnalysis: 'Shadow Trace திறக்கவும்',
    sampleWarning:
      'மாதிரி சோதனை வழக்குகள்: இவை கல்வி மற்றும் செயல்விளக்க நோக்கத்திற்காக உருவாக்கப்பட்டவை; உண்மையான அச்சுறுத்தல் தகவலாகக் கருத வேண்டாம்.',
    runSample: 'சோதனை இயக்கு',
    downloadSampleQr: 'QR படத்தைச் சேமி',
    decodeError: 'இந்தப் படத்தில் செல்லுபடியாகும் QR குறியீடு கிடைக்கவில்லை. தெளிவான படத்தை முயற்சிக்கவும்.',
    invalidFile: 'ஆதரிக்கப்படாத கோப்பு வடிவம் அல்லது அளவு. 10 MB-க்கு குறைவான PNG/JPG/JPEG/WEBP பதிவேற்றவும்.',
  },
  analysis: {
    title: 'அச்சுறுத்தல் பகுப்பாய்வு',
    shadowTrace: 'Shadow Trace தடயவியல் ஆய்வு',
    whyDangerous: 'இது ஏன் ஆபத்தானது?',
    emptyTitle: 'எந்த ஸ்கேனும் தேர்ந்தெடுக்கப்படவில்லை',
    emptySubtitle: 'அறிக்கையைப் பார்க்க ஒரு QR குறியீட்டை ஸ்கேன் செய்யவும் அல்லது வரலாற்றிலிருந்து தேர்ந்தெடுக்கவும்.',
    goToScanner: 'ஸ்கேனருக்குச் செல்லவும்',
    riskScore: 'ஆபத்து மதிப்பெண்',
    destinationUrl: 'பிரித்தெடுக்கப்பட்ட இலக்கு',
    domainName: 'டொமைன் பெயர்',
    protocol: 'நெறிமுறை',
    contentType: 'தகவல் வகை',
    urlLength: 'முகவரி நீளம்',
    subdomains: 'துணை டொமைன் அடுக்கு',
    port: 'போர்ட்',
    pathLabel: 'பாதை',
    verificationLabel: 'சரிபார்ப்பு நிலை',
    localHeuristics: 'உள்ளூர் பகுப்பாய்வு',
    externalIntel: 'வெளிப்புற அச்சுறுத்தல் நுண்ணறிவு',
    verifiedMalicious: 'உறுதிப்படுத்தப்பட்ட ஆபத்து',
    unverifiedSuspicious: 'சரிபார்க்கப்படாத சந்தேகம்',
    noSafetyGuarantee:
      'முக்கியம்: குறைந்த மதிப்பெண் அல்லது எச்சரிக்கை இல்லாமை ஒரு இணையதளம் முழுமையாகப் பாதுகாப்பானது என்பதை உறுதிப்படுத்தாது. டொமைனை எப்போதும் சரிபார்க்கவும்.',
    aiSummaryTitle: 'AI தடயவியல் சுருக்கம்',
    generateAiSummary: 'AI சுருக்கம் உருவாக்கு',
    generatingAi: 'உருவாக்கப்படுகிறது...',
    noFindings: 'உள்ளூர் சோதனையில் சந்தேகத்திற்குரிய அறிகுறிகள் இல்லை. இருப்பினும் திறப்பதற்கு முன் சரிபார்க்கவும்.',
    evidence: 'ஆதாரம்',
    recommendation: 'பரிந்துரை',
    simulatedBadge: 'மாதிரி சோதனை',
    downloadPdf: 'PDF பதிவிறக்கு',
    downloadTxt: 'TXT பதிவிறக்கு',
    backToHistory: 'ஸ்கேன் வரலாறு',
  },
  history: {
    title: 'ஸ்கேன் வரலாறு',
    subtitle: 'SQLite தரவுத்தளத்தில் சேமிக்கப்பட்ட அனைத்து QR குறியீடு ஆய்வு பதிவுகள்.',
    searchPlaceholder: 'ID, டொமைன் அல்லது URL மூலம் தேடுக...',
    filterAll: 'அனைத்து நிலைகள்',
    exportCsv: 'CSV ஏற்றுமதி',
    clearAll: 'அனைத்தையும் அழி',
    confirmClearTitle: 'அனைத்து ஸ்கேன் வரலாற்றையும் அழிக்கவா?',
    confirmClearBody: 'SQLite தரவுத்தளத்தில் உள்ள அனைத்துப் பதிவுகளும் நிரந்தரமாக நீக்கப்படும்.',
    confirmDeleteTitle: 'இந்தப் பதிவை நீக்கவா?',
    confirmDeleteBody: 'தேர்ந்தெடுக்கப்பட்ட பதிவு தரவுத்தளத்திலிருந்து நிரந்தரமாக நீக்கப்படும்.',
    cancel: 'ரத்து செய்',
    confirm: 'நீக்கு',
    emptyTitle: 'ஸ்கேன் வரலாறு காலியாக உள்ளது',
    emptySubtitle: 'வரலாற்றைப் பதிவு செய்ய ஒரு QR குறியீட்டை ஸ்கேன் செய்யவும்.',
    colId: 'ஸ்கேன் ID',
    colTarget: 'பிரித்தெடுக்கப்பட்ட முகவரி',
    colDate: 'தேதி & நேரம்',
    colScore: 'மதிப்பெண்',
    colLevel: 'வகைப்பாடு',
    colActions: 'செயல்கள்',
    viewReport: 'ஆய்வு செய்',
    deleteRecord: 'நீக்கு',
  },
  reports: {
    title: 'பாதுகாப்பு அறிக்கைகள்',
    subtitle: 'PDF மற்றும் TXT தடயவியல் அறிக்கைகளை உருவாக்கவும் அல்லது முழு வரலாற்றையும் CSV ஆகப் பதிவிறக்கவும்.',
    exportHistoryCsv: 'முழு CSV பதிவிறக்கு',
    selectScan: 'ஸ்கேன் பதிவைத் தேர்ந்தெடு',
    pdfCardTitle: 'PDF தடயவியல் அறிக்கை',
    pdfCardDesc: 'QR SHADOW முத்திரையுடன் கூடிய முழு ஆபத்து மதிப்பீடு மற்றும் பாதுகாப்பு பரிந்துரைகள்.',
    txtCardTitle: 'உரை அறிக்கை (.TXT)',
    txtCardDesc: 'கல்வி சமர்ப்பிப்பு மற்றும் பகிர்விற்கான எளிய உரை அறிக்கை.',
    csvCardTitle: 'வரலாறு ஏற்றுமதி (.CSV)',
    csvCardDesc: 'அனைத்து சேமிக்கப்பட்ட பதிவுகளையும் அட்டவணை வடிவில் பதிவிறக்கு.',
    previewTitle: 'அறிக்கை முன்னோட்டம்',
    downloadPdfBtn: 'PDF பதிவிறக்கு',
    downloadTxtBtn: 'TXT பதிவிறக்கு',
    downloadCsvBtn: 'CSV பதிவிறக்கு',
    noScansTitle: 'அறிக்கைகள் உருவாக்க முதலில் ஒரு QR குறியீட்டை ஸ்கேன் செய்யவும்.',
  },
  about: {
    title: 'QR SHADOW பற்றி',
    subtitle: 'பாதுகாப்பான QR குறியீடு பகுப்பாய்வு மற்றும் ஃபிஷிங் கண்டறிதலுக்கான சைபர் பாதுகாப்பு திட்டம்.',
    missionTitle: 'திட்டத்தின் நோக்கம்',
    missionBody:
      'QR SHADOW நம்பகமற்ற இணைப்புகளைத் திறக்காமலேயே ஆய்வு செய்து, Shadow Trace மூலம் URL அமைப்பைப் பிரித்தறிந்து, ஆங்கிலம் மற்றும் தமிழில் எளிய பாதுகாப்பு விளக்கங்களை வழங்குகிறது.',
    architectureTitle: 'பாதுகாப்பு கட்டமைப்பு',
    ethicsTitle: 'பொறுப்பான பாதுகாப்பு அணுகுமுறை',
    ethicsBody:
      'ஸ்கேன் செய்யப்பட்ட இணைய முகவரிகளுக்கு எமது சர்வரோ உலாவியோ ஒருபோதும் நேரடியாகச் செல்லாது. API விசைகள் சர்வர் சூழலில் மட்டுமே பாதுகாப்பாக வைக்கப்படுகின்றன.',
    techStackTitle: 'பயன்படுத்தப்பட்ட தொழில்நுட்பங்கள்',
  },
  settings: {
    title: 'அமைப்புகள்',
    subtitle: 'மொழி, வெளிப்புற அச்சுறுத்தல் சோதனைகள் மற்றும் அனிமேஷன் விருப்பங்களை மாற்றவும்.',
    languageTitle: 'மொழித் தேர்வு',
    languageDesc: 'அச்சுறுத்தல் விளக்கங்களையும் பரிந்துரைகளையும் ஆங்கிலம் அல்லது தமிழில் காண்க.',
    externalIntelTitle: 'வெளிப்புற அச்சுறுத்தல் நுண்ணறிவு சோதனைகள்',
    externalIntelDesc: 'அமைக்கப்பட்ட API சேவைகள் மூலம் (Safe Browsing, VirusTotal, URLhaus) சரிபார்க்க அனுமதி.',
    animationsTitle: 'அனிமேஷன் மற்றும் பின்னணி',
    animationsDesc: 'துகள் பின்னணி மற்றும் ஸ்கேனர் அசைவு விளைவுகளை இயக்கவும்.',
    integrationsTitle: 'சர்வர் அச்சுறுத்தல் சேவைகளின் நிலை',
    integrationsDesc: 'API விசைகள் சர்வர் சூழல் மாறிகளில் மட்டுமே பாதுகாக்கப்படுகின்றன.',
    configured: 'சர்வரில் அமைக்கப்பட்டுள்ளது',
    notConfigured: 'அமைக்கப்படவில்லை (உள்ளூர் பகுப்பாய்வு செயல்படுகிறது)',
    databaseTitle: 'நிரந்தர தரவுத்தளம்',
    saveSuccess: 'அமைப்புகள் சேமிக்கப்பட்டன.',
  },
  common: {
    english: 'English',
    tamil: 'தமிழ்',
    simulatedLabel: 'மாதிரி சோதனை',
    realScanLabel: 'உண்மையான ஸ்கேன்',
    copied: 'பாதுகாப்பாக நகலெடுக்கப்பட்டது.',
    riskLabels: {
      'LOW RISK': 'குறைந்த ஆபத்து',
      SUSPICIOUS: 'சந்தேகம்',
      'HIGH RISK': 'அதிக ஆபத்து',
    },
    verificationLabels: {
      local_only: 'உள்ளூர் பகுப்பாய்வு மட்டும்',
      external_checked: 'வெளிப்புற சேவைகள் சரிபார்க்கப்பட்டன',
      verified_malicious: 'உறுதிப்படுத்தப்பட்ட ஆபத்து',
      unverified_suspicious: 'சரிபார்க்கப்படாத சந்தேகம்',
    },
  },
};

export function getTranslations(lang: Language): Translations {
  return lang === 'ta' ? ta : en;
}
