// Keni-2-Systema: servidor mínimo para Render
const express = require('express');
const path = require('path');

const VERSION = 'v1.0';
const app = express();

app.use(express.static(path.join(__dirname, 'public')));
app.get('/health', (req, res) => res.json({ ok: true, version: VERSION }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Keni-2-Systema ${VERSION} en el puerto ${PORT}`));
