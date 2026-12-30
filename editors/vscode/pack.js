// SPDX-License-Identifier: Apache-2.0

// Makes the file for the marketplace: a zip with the extension and two texts
// that describe it. It needs only Node.js, and the same files always give the
// same bytes.
//
//   node pack.js [the new file]
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

// Its name here, and in the file. Nothing else goes in.
const files = {
  'package.json': 'package.json', 'README.md': 'readme.md', 'CHANGELOG.md': 'changelog.md', LICENSE: 'LICENSE.txt',
  'icon.png': 'icon.png', 'extension.js': 'extension.js', 'results.js': 'results.js',
};

const escape = (text) => String(text).replace(/[&<>"']/g, (one) => `&#${one.charCodeAt(0)};`);

function manifest(about) {
  const web = about.repository.url.replace(/\.git$/, '');
  const property = (name, value) => `      <Property Id="Microsoft.VisualStudio.${name}" Value="${escape(value)}" />\n`;
  const asset = (type, name) => `    <Asset Type="Microsoft.VisualStudio.${type}" Path="extension/${name}" Addressable="true" />\n`;
  return `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="${escape(about.name)}" Version="${escape(about.version)}" Publisher="${escape(about.publisher)}" />
    <DisplayName>${escape(about.displayName)}</DisplayName>
    <Description xml:space="preserve">${escape(about.description)}</Description>
    <Tags>${escape(about.keywords.join(','))}</Tags>
    <Categories>${escape(about.categories.join(','))}</Categories>
    <GalleryFlags>Public</GalleryFlags>
    <Properties>
${property('Code.Engine', about.engines.vscode)}${property('Code.ExtensionDependencies', '')}${property('Code.ExtensionPack', '')}${
  property('Code.ExtensionKind', 'workspace')}${property('Code.LocalizedLanguages', '')}${property('Code.EnabledApiProposals', '')}${
  property('Code.ExecutesCode', 'true')}${property('Services.Links.Source', about.repository.url)}${property('Services.Links.Getstarted', about.repository.url)}${
  property('Services.Links.GitHub', web + '.git')}${property('Services.Links.Support', about.bugs.url)}${property('Services.Links.Learn', about.homepage)}${
  property('Services.Branding.Color', about.galleryBanner.color)}${property('Services.Branding.Theme', about.galleryBanner.theme)}${
  property('Services.GitHubFlavoredMarkdown', 'true')}${property('Services.Content.Pricing', about.pricing)}    </Properties>
    <License>extension/LICENSE.txt</License>
    <Icon>extension/icon.png</Icon>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>
  </Installation>
  <Dependencies/>
  <Assets>
${asset('Code.Manifest', 'package.json')}${asset('Services.Content.Details', 'readme.md')}${asset('Services.Content.Changelog', 'changelog.md')}${
  asset('Services.Content.License', 'LICENSE.txt')}${asset('Services.Icons.Default', 'icon.png')}  </Assets>
</PackageManifest>
`;
}

const types = `<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">${Object.entries({
  json: 'application/json', md: 'text/markdown', txt: 'text/plain', png: 'image/png', js: 'application/javascript', vsixmanifest: 'text/xml',
}).map(([ending, type]) => `<Default Extension=".${ending}" ContentType="${type}"/>`).join('')}</Types>
`;

function crc32(data) {
  let sum = ~0;
  for (const byte of data) {
    sum ^= byte;
    for (let i = 0; i < 8; i++) sum = (sum >>> 1) ^ (sum & 1 ? 0xedb88320 : 0);
  }
  return ~sum >>> 0;
}

/** zip joins files, all with the first day that a zip file knows. */
function zip(entries) {
  const parts = [];
  const list = [];
  let at = 0;
  for (const [name, data] of entries) {
    const packed = zlib.deflateRawSync(data, { level: 9 });
    const head = Buffer.alloc(26);
    head.writeUInt16LE(20, 0); // The version that can open it.
    head.writeUInt16LE(8, 4); // Deflate.
    head.writeUInt16LE(0x21, 8); // 1 January 1980.
    head.writeUInt32LE(crc32(data), 10);
    head.writeUInt32LE(packed.length, 14);
    head.writeUInt32LE(data.length, 18);
    head.writeUInt16LE(Buffer.byteLength(name), 22);
    parts.push(Buffer.from('PK\x03\x04', 'latin1'), head, Buffer.from(name), packed);
    const rest = Buffer.alloc(14);
    rest.writeUInt32LE(at, 10);
    list.push(Buffer.from('PK\x01\x02\x14\x00', 'latin1'), head, rest, Buffer.from(name));
    at += 4 + head.length + Buffer.byteLength(name) + packed.length;
  }
  const directory = Buffer.concat(list);
  const end = Buffer.alloc(18);
  end.writeUInt16LE(entries.length, 4);
  end.writeUInt16LE(entries.length, 6);
  end.writeUInt32LE(directory.length, 8);
  end.writeUInt32LE(at, 12);
  return Buffer.concat([...parts, directory, Buffer.from('PK\x05\x06', 'latin1'), end]);
}

function pack(folder = __dirname) {
  const read = (name) => fs.readFileSync(path.join(folder, name));
  return zip([
    ['extension.vsixmanifest', Buffer.from(manifest(JSON.parse(read('package.json'))))],
    ['[Content_Types].xml', Buffer.from(types)],
    ...Object.entries(files).map(([here, there]) => ['extension/' + there, read(here)]),
  ]);
}

if (require.main === module) {
  const about = require('./package.json');
  const target = path.resolve(process.argv[2] || path.join(__dirname, '..', '..', 'dist', `quantum-check-vscode-${about.version}.vsix`));
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, pack());
  console.log(target);
}

module.exports = { pack, files };
