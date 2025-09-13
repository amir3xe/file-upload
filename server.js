// server.js
const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
// contrôle anti-abus pour FLAG_P1
const p1GivenByIP = new Map();         // ip -> count de P1 donnés
const p1GivenFiles = new Set();        // noms de fichiers ayant déjà reçu P1
const quarantineCountByIP = new Map(); // ip -> nb de fichiers mis en quarantaine

const P1_MAX_PER_IP = 1;               // configurable : max P1 par IP
const QUARANTINE_P1_LIMIT = 2;         // si > limite, on ne donne plus P1


const UP_DIR = path.join(__dirname, 'uploads');
const QUARANTINE_DIR = path.join(__dirname, 'quarantine');
if (!fs.existsSync(UP_DIR)) fs.mkdirSync(UP_DIR, { recursive: true });
if (!fs.existsSync(QUARANTINE_DIR)) fs.mkdirSync(QUARANTINE_DIR, { recursive: true });

const app = express();
app.use(express.json());

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8 * 1024 * 1024 } });

// Flags (remplace par tes valeurs)
const FLAG_P1 = "CTF{clienT_filter";
const FLAG_P2 = "FIL____3_uploaD_MASt3gh}";
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'main.html')));

// whitelist client attendue
const CLIENT_WHITELIST = ['.jpg', '.jpeg', '.png'];
function isOutsideClientWhitelist(name) {
    if (!name) return false;
    const l = name.toLowerCase();
    return !CLIENT_WHITELIST.some(ext => l.endsWith(ext));
}

// magic checks (PNG/JPEG)
function startsWith(buf, pattern) {
    if (!buf || buf.length < pattern.length) return false;
    for (let i = 0; i < pattern.length; i++) if (buf[i] !== pattern[i]) return false;
    return true;
}
function isPng(buf) { return startsWith(buf, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]); }
function isJpeg(buf) {
    if (!buf || buf.length < 4) return false;
    if (!(buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF)) return false;
    const m = buf[3];
    if (m >= 0xE0 && m <= 0xEF) return true;
    if (m === 0xFE) return true;
    try {
        const head = buf.slice(0, 128).toString('latin1');
        if (head.includes('JFIF') || head.includes('Exif')) return true;
    } catch (e) { }
    return false;
}
function validateMagic(buf) { if (!buf) return false; if (isPng(buf)) return 'png'; if (isJpeg(buf)) return 'jpeg'; return false; }

// mapping mémoire : quels fichiers ont passé le magic (autorise flag)
const allowedForFlag = new Set(); // stocke noms de fichiers qui ont passé magic

// public upload endpoint
app.post('/api/uploads', upload.single('file'), (req, res) => {
    if (!req.file) return res.status(400).send('No file uploaded');
    const originalName = path.basename(req.file.originalname || 'upload.bin');
    const buf = req.file.buffer;

    // si extension autorisée : on sauvegarde et on répond simplement (pas d'URL, pas de flag)
    const ext = path.extname(originalName).toLowerCase();
    if (['.jpg', '.jpeg', '.png'].includes(ext)) {
        const target = path.join(UP_DIR, originalName);
        if (!target.startsWith(UP_DIR)) return res.status(400).send('Invalid filename');

        return fs.writeFile(target, buf, (err) => {
            if (err) {
                console.error('Write error', err);
                return res.status(500).send('Save error');
            }
            // réponse minimale : fichier sauvegardé, rien d'autre
            return res.status(201).send('Uploaded');
        });
    }

    // FILTRE 2 : magic check
    // FILTRE 2 : magic check
    const kind = validateMagic(buf);
    if (!kind) {
        const html = `<p>FLAG_P1: ${FLAG_P1}</p>
                  <p>Continue to pass the second filter to get the flag</p>`;
        const qpath = path.join(QUARANTINE_DIR, originalName);
        fs.writeFile(qpath, buf, (err) => {
            if (err) console.error('Quarantine write error', err);

            // met à jour compteur quarantaine par IP
            const ip = (req.ip || req.connection.remoteAddress || 'unknown').toString();
            quarantineCountByIP.set(ip, (quarantineCountByIP.get(ip) || 0) + 1);
            const ipQuarantineCount = quarantineCountByIP.get(ip);

            // logique P1 : seulement si hors-whitelist ET pas déjà donné pour ce fichier ET pas dépassé les quotas IP
            if (isOutsideClientWhitelist(originalName)) {
                const alreadyGivenForFile = p1GivenFiles.has(originalName);
                const givenCountForIP = p1GivenByIP.get(ip) || 0;

                const abused = givenCountForIP >= P1_MAX_PER_IP || ipQuarantineCount > QUARANTINE_P1_LIMIT;

                if (!alreadyGivenForFile && !abused) {
                    // délivrer P1 et enregistrer l'émission
                    p1GivenFiles.add(originalName);
                    p1GivenByIP.set(ip, givenCountForIP + 1);

                    if (!res.headersSent) {
                        return res.status(202).send(`${html}`);
                    } else {
                        try { res.write(`${html}\n`); } catch (e) { }
                        return res.end();
                    }

                } else {
                    // ne pas renvoyer P1 (soit déjà donné pour ce fichier, soit IP a dépassé quota)
                    if (!res.headersSent) return res.status(415).send('Unsupported media type');
                    else return res.end();
                }
            }

            // si pas hors-whitelist, comportement normal -> 415
            if (!res.headersSent) return res.status(415).send('Unsupported media type');
            else return res.end();
        });
        return;
    }


    // magic OK -> save to uploads and mark allowedForFlag
    const target = path.join(UP_DIR, originalName);
    if (!target.startsWith(UP_DIR)) return res.status(400).send('Invalid filename');
    fs.writeFile(target, buf, (err) => {
        if (err) {
            console.error('Write error', err);
            if (!res.headersSent) return res.status(500).send('Save error');
            else return res.end();
        }
        // mark file as allowed to read flag
        allowedForFlag.add(originalName);
        // if we haven't already responded with FLAG_P1, redirect to secret file URL
        const secretFileUrl = `/77q97q07988-qjao917nnsouheq-1jdoihi9/files/${encodeURIComponent(originalName)}`;
        const secretFlagUrl = `/77q97q07988-qjao917nnsouheq-1jdoihi9/${encodeURIComponent(originalName)}/flag.txt`; // where flag lives (only returns FLAG_P2 if allowed)
        if (!res.headersSent) {
            // respond with info and the secret file URL (redirect user to secret file)
            return res.status(201).json({
                ok: true,
                file: secretFileUrl,
                note: `To get PART 2 of the flag, request GET ${secretFlagUrl}`
            });
        } else {
            // if P1 already sent, finish by writing the URLs then ending
            res.write(`Uploaded -> ${secretFileUrl}\n`);
            res.write(`Flag endpoint -> ${secretFlagUrl}\n`);
            return res.end();
        }
    });
});

// secret: serve uploaded file at /secret/files/:name (no flag here)
app.get('/77q97q07988-qjao917nnsouheq-1jdoihi9/files/:name', (req, res) => {
    const name = path.basename(req.params.name || '');
    const fp = path.join(UP_DIR, name);
    if (!fp.startsWith(UP_DIR)) return res.status(400).send('Invalid');
    if (!fs.existsSync(fp)) return res.status(404).send('Not found');
    return res.sendFile(fp);
});

// secret: flag endpoint: only returns FLAG_P2 if file passed magic earlier
app.get('/77q97q07988-qjao917nnsouheq-1jdoihi9/:name/flag.txt', (req, res) => {
    const name = path.basename(req.params.name || '');
    if (!allowedForFlag.has(name)) return res.status(403).send('Access denied');
    // return part2
    return res.type('text/plain').send(FLAG_P2);
});

// serve uploads optionally
app.use('/uploads', express.static(UP_DIR));

// health
app.get('/.health', (req, res) => res.send('ok'));

// start
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Listening ${PORT}`));
