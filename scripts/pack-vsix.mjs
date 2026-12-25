#!/usr/bin/env node
/**
 * Zero-dependency Open Packaging Conventions (.vsix) packager for LayerLantern — Dockerfile & Compose Auditor.
 * Produces a standard VS Code Marketplace .vsix ZIP archive containing:
 *   - [Content_Types].xml (verified to cover 100% of packaged parts)
 *   - extension.vsixmanifest (with d:Source="File" and galleryBanner Branding properties)
 *   - extension/package.json, extension/README.md, extension/LICENSE.txt,
 *     extension/src/extension.js, extension/src/core/*.js, extension/icon.png
 *
 * Verified with `unzip -t`. Uses only Node built-in modules (fs, path, zlib).
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

// Standard IEEE 802.3 CRC32 table
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Pure-Node ZIP archive builder (DEFLATE method 8 + Unix version made by + proper local/central headers + EOCD).
 */
function buildZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // Deterministic DOS timestamp (2026-12-13 00:00:00)
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (12 << 5) | 13;
  // Standard Unix version made by: host OS = 3 (Unix), ZIP spec = 2.0 (20) -> 788
  const versionMadeByUnix = (3 << 8) | 20;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name.replace(/\\/g, '/'), 'utf8');
    const dataBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const compressedBuf = zlib.deflateRawSync(dataBuf, { level: 9 });
    const checksum = crc32(dataBuf);

    // Local File Header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // signature
    localHeader.writeUInt16LE(20, 4); // version needed (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8); // compression method: DEFLATE
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressedBuf.length, 18);
    localHeader.writeUInt32LE(dataBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra length

    localParts.push(localHeader, nameBuf, compressedBuf);

    // Central Directory Header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // signature
    centralHeader.writeUInt16LE(versionMadeByUnix, 4); // version made by (Unix 788)
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 flag
    centralHeader.writeUInt16LE(8, 10); // DEFLATE
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressedBuf.length, 20);
    centralHeader.writeUInt32LE(dataBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra length
    centralHeader.writeUInt16LE(0, 32); // comment length
    centralHeader.writeUInt16LE(0, 34); // disk start
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38); // Unix file mode 0644
    centralHeader.writeUInt32LE(offset, 42); // relative offset of local header

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressedBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // EOCD signature
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // disk with central dir
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...localParts, centralDir, eocd]);
}

function xmlEscape(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildContentTypesXml() {
  return `<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension=".vsixmanifest" ContentType="text/xml"/>
  <Default Extension=".json" ContentType="application/json"/>
  <Default Extension=".js" ContentType="application/javascript"/>
  <Default Extension=".md" ContentType="text/markdown"/>
  <Default Extension=".png" ContentType="image/png"/>
  <Default Extension=".txt" ContentType="text/plain"/>
</Types>
`;
}

function buildVsixManifestXml(pkg) {
  const categories = (pkg.categories || []).join(',');
  const tags = (pkg.keywords || []).join(',');
  const bannerColor = (pkg.galleryBanner && pkg.galleryBanner.color) || '#1E1E2E';
  const bannerTheme = (pkg.galleryBanner && pkg.galleryBanner.theme) || 'dark';
  const repoUrl =
    pkg.repository && typeof pkg.repository === 'object'
      ? pkg.repository.url
      : typeof pkg.repository === 'string'
        ? pkg.repository
        : '';
  const bugsUrl =
    pkg.bugs && typeof pkg.bugs === 'object'
      ? pkg.bugs.url
      : typeof pkg.bugs === 'string'
        ? pkg.bugs
        : '';

  const extraProps = [];
  if (repoUrl) {
    extraProps.push(`      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="${xmlEscape(repoUrl)}" />`);
    extraProps.push(`      <Property Id="Microsoft.VisualStudio.Services.Links.Getstarted" Value="${xmlEscape(repoUrl)}" />`);
  }
  if (bugsUrl) {
    extraProps.push(`      <Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="${xmlEscape(bugsUrl)}" />`);
  }

  return `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="${xmlEscape(pkg.name)}" Version="${xmlEscape(pkg.version)}" Publisher="${xmlEscape(pkg.publisher)}" />
    <DisplayName>${xmlEscape(pkg.displayName)}</DisplayName>
    <Description xml:space="preserve">${xmlEscape(pkg.description)}</Description>
    <Tags>${xmlEscape(tags)}</Tags>
    <Categories>${xmlEscape(categories)}</Categories>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="${xmlEscape(pkg.engines.vscode)}" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value="" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value="" />
      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace" />
      <Property Id="Microsoft.VisualStudio.Services.Branding.Color" Value="${xmlEscape(bannerColor)}" />
      <Property Id="Microsoft.VisualStudio.Services.Branding.Theme" Value="${xmlEscape(bannerTheme)}" />
${extraProps.join('\n')}
    </Properties>
    <License>extension/LICENSE.txt</License>
    <Icon>extension/${xmlEscape(pkg.icon)}</Icon>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" d:Source="File" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" d:Source="File" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE.txt" Addressable="true" d:Source="File" />
    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/${xmlEscape(pkg.icon)}" Addressable="true" d:Source="File" />
  </Assets>
</PackageManifest>
`;
}

/**
 * Enforce ECMA-376 OPC invariant: every part (except [Content_Types].xml) must be covered
 * by a <Default Extension="..."> or <Override PartName="..."> entry.
 */
function assertOpcCoverage(contentTypesXml, zipEntries) {
  const defaultExts = new Set(
    [...contentTypesXml.matchAll(/Extension="([^"]*)"/g)].map((m) => m[1].toLowerCase())
  );
  const overrides = new Set([...contentTypesXml.matchAll(/PartName="([^"]*)"/g)].map((m) => m[1]));

  const uncovered = [];
  for (const entry of zipEntries) {
    if (entry.name === '[Content_Types].xml') continue;
    const ext = path.extname(entry.name).toLowerCase();
    const partName = `/${entry.name}`;
    const coveredByDefault = ext !== '' && (defaultExts.has(ext) || defaultExts.has(ext.slice(1)));
    const coveredByOverride = overrides.has(partName);
    if (!coveredByDefault && !coveredByOverride) {
      uncovered.push(entry.name);
    }
  }
  if (uncovered.length > 0) {
    throw new Error(`OPC coverage check failed — unmapped parts: ${uncovered.join(', ')}`);
  }
}

const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

// Map source file path -> packaged path inside extension/ (matching vsce LicenseProcessor: LICENSE -> LICENSE.txt)
const coreDir = path.join(ROOT, 'src', 'core');
const coreFiles = fs.readdirSync(coreDir).filter((f) => f.endsWith('.js')).sort();
if (coreFiles.length === 0) throw new Error('No src/core/*.js files found');
const shippedFiles = [
  { src: 'package.json', dest: 'extension/package.json' },
  { src: 'README.md', dest: 'extension/README.md' },
  { src: 'LICENSE', dest: 'extension/LICENSE.txt' },
  { src: 'icon.png', dest: 'extension/icon.png' },
  { src: 'src/extension.js', dest: 'extension/src/extension.js' },
  ...coreFiles.map((f) => ({ src: `src/core/${f}`, dest: `extension/src/core/${f}` })),
];

const contentTypesXml = buildContentTypesXml();
const zipEntries = [
  { name: '[Content_Types].xml', data: contentTypesXml },
  { name: 'extension.vsixmanifest', data: buildVsixManifestXml(pkg) },
];

for (const fileSpec of shippedFiles) {
  const abs = path.join(ROOT, fileSpec.src);
  if (!fs.existsSync(abs)) {
    throw new Error(`Missing required shipped file: ${fileSpec.src}`);
  }
  zipEntries.push({
    name: fileSpec.dest,
    data: fs.readFileSync(abs),
  });
}

assertOpcCoverage(contentTypesXml, zipEntries);

const distDir = path.join(ROOT, 'dist');
fs.mkdirSync(distDir, { recursive: true });
const outFile = path.join(distDir, `${pkg.name}-${pkg.version}.vsix`);
const zipBuffer = buildZip(zipEntries);
fs.writeFileSync(outFile, zipBuffer);

console.log(`Built VSIX: ${outFile} (${zipBuffer.length} bytes, ${zipEntries.length} entries)`);
