const { readFileSync, readdirSync, writeFileSync } = require('node:fs');
const { join, resolve } = require('node:path');
const AdmZip = require('adm-zip');
const hbs = require('hbs');

const root = resolve(__dirname, '../..');

function addDirectory(archive, directory) {
  for (const entry of readdirSync(join(root, directory), { withFileTypes: true })) {
    const path = directory + '/' + entry.name;
    if (entry.isDirectory()) {
      addDirectory(archive, path);
    } else if (entry.isFile()) {
      archive.addFile(path, readFileSync(join(root, path)));
    }
  }
}

const output = resolve(process.argv[2] ?? 'mk.js.zip');
const archive = new AdmZip();

const template = readFileSync(join(__dirname, 'launcher.hbs'), 'utf8');
archive.addFile('start.html', Buffer.from(hbs.compile(template)({ title: 'mk.js', port: 55555 })));
addDirectory(archive, 'game');

for (const name of ['games.js', 'package.json', 'package-lock.json', 'server.js']) {
  archive.addFile('server/' + name, readFileSync(join(root, 'server', name)));
}

for (const entry of archive.getEntries()) {
  // This release can emit invalid DEFLATE data. Store the files verbatim.
  entry.header.method = 0;
  const packHeader = entry.packHeader.bind(entry);
  entry.packHeader = () => {
    // The central directory uses a signed CRC write in adm-zip 0.4.7.
    const crc = entry.header.crc;
    entry.header.crc = crc | 0;
    try {
      return packHeader();
    } finally {
      entry.header.crc = crc;
    }
  };
}

writeFileSync(output, archive.toBuffer(), { flag: 'wx' });
console.log('Created ' + output);
