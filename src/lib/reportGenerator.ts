import { jsPDF } from 'jspdf';
import type { Language, ScanRecord } from '../shared/types';
import { defangUrl } from '../shared/threatEngine';

export function buildTextReport(scan: ScanRecord, language: Language): string {
  const isTa = language === 'ta';
  const lines: string[] = [];

  lines.push('================================================================');
  lines.push('QR SHADOW — MALICIOUS QR CODE DETECTION & THREAT INTELLIGENCE');
  lines.push('SCAN BEYOND THE CODE. DETECT BEYOND THE THREAT.');
  lines.push('================================================================');
  lines.push('');
  lines.push(`${isTa ? 'ஸ்கேன் ID' : 'Scan ID'}: ${scan.id}`);
  lines.push(`${isTa ? 'தேதி மற்றும் நேரம்' : 'Date & Time'}: ${new Date(scan.createdAt).toLocaleString()}`);
  lines.push(`${isTa ? 'ஆதாரம்' : 'Source'}: ${scan.source.toUpperCase()}${scan.isSimulated ? ' (SIMULATED SAMPLE)' : ''}`);
  lines.push(`${isTa ? 'ஆபத்து மதிப்பெண்' : 'Risk Score'}: ${scan.riskScore}/100`);
  lines.push(`${isTa ? 'வகைப்பாடு' : 'Classification'}: ${scan.riskLevel}`);
  lines.push(`${isTa ? 'சரிபார்ப்பு நிலை' : 'Verification Status'}: ${scan.verificationStatus}`);
  lines.push('');
  lines.push('--- SHADOW TRACE DETAILS ---');
  lines.push(`${isTa ? 'பிரித்தெடுக்கப்பட்ட முகவரி (Defanged)' : 'Extracted Payload (Defanged)'}: ${defangUrl(scan.rawContent)}`);
  lines.push(`${isTa ? 'தகவல் வகை' : 'Content Type'}: ${scan.contentType}`);
  lines.push(`${isTa ? 'நெறிமுறை' : 'Protocol'}: ${scan.protocol ?? 'N/A'}`);
  lines.push(`${isTa ? 'டொமைன்' : 'Domain'}: ${scan.domain ?? 'N/A'}`);
  lines.push(`${isTa ? 'போர்ட்' : 'Port'}: ${scan.port ?? 'Default'}`);
  lines.push(`${isTa ? 'துணை டொமைன் அடுக்கு' : 'Subdomain Depth'}: ${scan.subdomainDepth}`);
  lines.push(`${isTa ? 'நீளம்' : 'Length'}: ${scan.urlLength} chars`);
  lines.push('');

  if (scan.aiSummaryEn || scan.aiSummaryTa) {
    lines.push('--- AI FORENSIC BRIEF ---');
    lines.push(isTa ? scan.aiSummaryTa || scan.aiSummaryEn || '' : scan.aiSummaryEn || '');
    lines.push('');
  }

  lines.push('--- DETECTED INDICATORS ---');
  if (scan.findings.length === 0) {
    lines.push(
      isTa
        ? 'உள்ளூர் சோதனையில் சந்தேகத்திற்குரிய அறிகுறிகள் இல்லை. இருப்பினும் திறப்பதற்கு முன் சரிபார்க்கவும்.'
        : 'No heuristic risk indicators detected. This does not guarantee complete safety.',
    );
  } else {
    scan.findings.forEach((f, idx) => {
      lines.push(`${idx + 1}. [${f.severity.toUpperCase()} | ${f.category === 'external_intel' ? 'EXTERNAL INTEL' : 'LOCAL HEURISTIC'}] ${isTa ? f.titleTa : f.titleEn}`);
      lines.push(`   ${isTa ? 'ஆதாரம்' : 'Evidence'}: ${f.evidence}`);
      lines.push(`   ${isTa ? 'விளக்கம்' : 'Explanation'}: ${isTa ? f.explanationTa : f.explanationEn}`);
      lines.push(`   ${isTa ? 'பரிந்துரை' : 'Recommendation'}: ${isTa ? f.recommendationTa : f.recommendationEn}`);
      lines.push('');
    });
  }

  lines.push('--- EXTERNAL THREAT INTELLIGENCE ---');
  scan.intelResults.forEach((intel) => {
    lines.push(`- ${intel.label}: ${intel.status.toUpperCase()}`);
    lines.push(`  ${isTa ? intel.summaryTa : intel.summaryEn}`);
  });
  lines.push('');
  lines.push('--- SECURITY DISCLAIMER ---');
  lines.push(
    isTa
      ? 'குறிப்பு: QR SHADOW ஒருபோதும் ஸ்கேன் செய்யப்பட்ட இணைப்புகளைத் தானாகத் திறக்காது. அச்சுறுத்தல் பட்டியலில் இல்லாமை முழுப் பாதுகாப்புக்கான உத்தரவாதம் அல்ல.'
      : 'Disclaimer: QR SHADOW never automatically visits scanned URLs. Absence of detected threats does not prove a destination is safe.',
  );

  return lines.join('\n');
}

export function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function wrapCanvasText(
  ctx: CanvasRenderingContext2D,
  text: string,
  maxWidth: number,
): string[] {
  const words = text.split(/\s+/);
  const lines: string[] = [];
  let current = '';
  for (const word of words) {
    const candidate = current ? `${current} ${word}` : word;
    if (ctx.measureText(candidate).width > maxWidth && current) {
      lines.push(current);
      current = word;
    } else {
      current = candidate;
    }
  }
  if (current) lines.push(current);
  return lines;
}

// Render Tamil PDF pages via Canvas so Unicode Tamil glyphs render crisply without needing custom TTF bundling
function generateCanvasPdf(scan: ScanRecord, language: Language): void {
  const reportText = buildTextReport(scan, language);
  const rawLines = reportText.split('\n');
  const pageWidth = 1240;
  const pageHeight = 1754;
  const marginX = 72;
  const startY = 120;
  const lineHeight = 32;
  const maxWidth = pageWidth - marginX * 2;

  const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
  const pdfW = doc.internal.pageSize.getWidth();
  const pdfH = doc.internal.pageSize.getHeight();

  const canvas = document.createElement('canvas');
  canvas.width = pageWidth;
  canvas.height = pageHeight;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const paintPageHeader = () => {
    ctx.fillStyle = '#080910';
    ctx.fillRect(0, 0, pageWidth, pageHeight);
    ctx.fillStyle = '#a855f7';
    ctx.fillRect(0, 0, pageWidth, 8);
    ctx.fillStyle = '#e2e8f0';
    ctx.font = 'bold 28px "Orbitron", "Noto Sans Tamil", sans-serif';
    ctx.fillText('QR SHADOW — FORENSIC REPORT', marginX, 68);
    ctx.fillStyle = '#22c55e';
    ctx.font = '18px "JetBrains Mono", monospace';
    ctx.fillText(scan.id, pageWidth - marginX - 240, 66);
  };

  paintPageHeader();
  let y = startY;
  let pageCount = 1;

  for (const rawLine of rawLines) {
    ctx.font = rawLine.startsWith('---')
      ? 'bold 21px "Inter", "Noto Sans Tamil", sans-serif'
      : '19px "Inter", "Noto Sans Tamil", sans-serif';
    ctx.fillStyle = rawLine.startsWith('---')
      ? '#c084fc'
      : rawLine.startsWith('===')
        ? '#475569'
        : '#e2e8f0';

    const wrapped = rawLine ? wrapCanvasText(ctx, rawLine, maxWidth) : [''];
    for (const line of wrapped) {
      if (y > pageHeight - 80) {
        if (pageCount > 1) doc.addPage();
        doc.addImage(canvas.toDataURL('image/png'), 'PNG', 0, 0, pdfW, pdfH);
        paintPageHeader();
        y = startY;
        pageCount += 1;
      }
      ctx.fillText(line, marginX, y);
      y += lineHeight;
    }
  }

  if (pageCount > 1) doc.addPage();
  doc.addImage(canvas.toDataURL('image/png'), 'PNG', 0, 0, pdfW, pdfH);
  doc.save(`qr-shadow-report-${scan.id}.pdf`);
}

export function downloadPdfReport(scan: ScanRecord, language: Language): void {
  if (language === 'ta') {
    generateCanvasPdf(scan, language);
    return;
  }

  const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const margin = 42;
  const contentW = pageW - margin * 2;
  let y = 0;

  // Branded dark banner
  doc.setFillColor(8, 9, 16);
  doc.rect(0, 0, pageW, 92, 'F');
  doc.setFillColor(168, 85, 247);
  doc.rect(0, 0, pageW, 4, 'F');

  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text('QR SHADOW', margin, 42);

  doc.setTextColor(192, 132, 252);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.text('SCAN BEYOND THE CODE. DETECT BEYOND THE THREAT.', margin, 60);

  doc.setTextColor(148, 163, 184);
  doc.setFontSize(9);
  doc.text(`Report ID: ${scan.id}`, pageW - margin, 40, { align: 'right' });
  doc.text(`Generated: ${new Date(scan.createdAt).toLocaleString()}`, pageW - margin, 56, {
    align: 'right',
  });
  if (scan.isSimulated) {
    doc.setTextColor(249, 115, 22);
    doc.text('SIMULATED ACADEMIC SAMPLE', pageW - margin, 72, { align: 'right' });
  }

  y = 122;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageH - 52) {
      doc.addPage();
      y = 48;
    }
  };

  // Risk summary banner
  const riskColor: [number, number, number] =
    scan.riskLevel === 'HIGH RISK'
      ? [239, 68, 68]
      : scan.riskLevel === 'SUSPICIOUS'
        ? [249, 115, 22]
        : [34, 197, 94];

  doc.setFillColor(241, 245, 249);
  doc.roundedRect(margin, y, contentW, 56, 4, 4, 'F');
  doc.setFillColor(riskColor[0], riskColor[1], riskColor[2]);
  doc.roundedRect(margin + 12, y + 10, 74, 36, 4, 4, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text(`${scan.riskScore}/100`, margin + 49, y + 34, { align: 'center' });

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.text(`Classification: ${scan.riskLevel}`, margin + 102, y + 25);

  doc.setTextColor(71, 85, 105);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.text(`Verification: ${scan.verificationStatus.replace(/_/g, ' ').toUpperCase()}  |  Source: ${scan.source.toUpperCase()}`, margin + 102, y + 42);

  y += 78;

  // Shadow Trace Structure
  doc.setTextColor(88, 28, 135);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('SHADOW TRACE — URL & PAYLOAD ANATOMY', margin, y);
  y += 14;
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, pageW - margin, y);
  y += 16;

  doc.setTextColor(30, 41, 59);
  doc.setFontSize(9.5);
  const metaRows: Array<[string, string]> = [
    ['Defanged Payload', defangUrl(scan.rawContent)],
    ['Domain', scan.domain ?? 'N/A'],
    ['Protocol / Port', `${scan.protocol ?? 'N/A'}  /  ${scan.port ?? 'Default'}`],
    ['Subdomains / Length', `${scan.subdomainDepth} level(s)  /  ${scan.urlLength} chars`],
    ['Content Type', scan.contentType.toUpperCase()],
  ];

  for (const [label, value] of metaRows) {
    ensureSpace(26);
    doc.setFont('helvetica', 'bold');
    doc.text(`${label}:`, margin, y);
    doc.setFont('helvetica', 'normal');
    const wrapped = doc.splitTextToSize(value, contentW - 118) as string[];
    doc.text(wrapped, margin + 118, y);
    y += Math.max(16, wrapped.length * 12 + 4);
  }

  y += 10;

  if (scan.aiSummaryEn) {
    ensureSpace(70);
    doc.setTextColor(88, 28, 135);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.text('AI FORENSIC BRIEF', margin, y);
    y += 14;
    doc.setDrawColor(203, 213, 225);
    doc.line(margin, y, pageW - margin, y);
    y += 16;
    doc.setTextColor(30, 41, 59);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    const wrappedAi = doc.splitTextToSize(scan.aiSummaryEn, contentW) as string[];
    doc.text(wrappedAi, margin, y);
    y += wrappedAi.length * 12 + 16;
  }

  // Threat Indicators
  ensureSpace(40);
  doc.setTextColor(88, 28, 135);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('DETECTED INDICATORS & RECOMMENDATIONS', margin, y);
  y += 14;
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, pageW - margin, y);
  y += 16;

  if (scan.findings.length === 0) {
    doc.setTextColor(51, 65, 85);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.text('No heuristic risk indicators were triggered. Still verify the sender and exact domain.', margin, y);
    y += 22;
  } else {
    for (const f of scan.findings) {
      const expLines = doc.splitTextToSize(`Explanation: ${f.explanationEn}`, contentW - 14) as string[];
      const recLines = doc.splitTextToSize(`Recommendation: ${f.recommendationEn}`, contentW - 14) as string[];
      ensureSpace(34 + (expLines.length + recLines.length) * 11);

      doc.setTextColor(15, 23, 42);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.text(
        `[${f.severity.toUpperCase()} | ${f.category === 'external_intel' ? 'EXTERNAL' : 'LOCAL'}] ${f.titleEn} (+${f.scoreImpact})`,
        margin,
        y,
      );
      y += 12;

      doc.setTextColor(71, 85, 105);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.text(`Evidence: ${f.evidence.slice(0, 110)}`, margin + 10, y);
      y += 11;
      doc.text(expLines, margin + 10, y);
      y += expLines.length * 11 + 2;
      doc.setTextColor(15, 118, 110);
      doc.text(recLines, margin + 10, y);
      y += recLines.length * 11 + 10;
    }
  }

  // External threat intel table
  ensureSpace(64);
  doc.setTextColor(88, 28, 135);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('EXTERNAL THREAT INTELLIGENCE STATUS', margin, y);
  y += 14;
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, pageW - margin, y);
  y += 16;

  for (const intel of scan.intelResults) {
    const sumLines = doc.splitTextToSize(`${intel.label} (${intel.status.replace(/_/g, ' ')}): ${intel.summaryEn}`, contentW) as string[];
    ensureSpace(sumLines.length * 11 + 8);
    doc.setTextColor(30, 41, 59);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.text(sumLines, margin, y);
    y += sumLines.length * 11 + 6;
  }

  // Footer disclaimer
  ensureSpace(40);
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, pageH - 42, pageW - margin, pageH - 42);
  doc.setTextColor(100, 116, 139);
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(8);
  doc.text(
    'QR SHADOW never automatically visits scanned URLs. Absence of flagged indicators does not guarantee safety.',
    margin,
    pageH - 28,
  );

  doc.save(`qr-shadow-report-${scan.id}.pdf`);
}

export function triggerCsvDownload(): void {
  const a = document.createElement('a');
  a.href = '/api/scans/export/csv';
  a.download = 'qr-shadow-scan-history.csv';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}
