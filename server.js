console.log('KELOMPOK 7:');
console.log('1. Trayya Azzahra Baso - F5512520100');
console.log('2. Rahmita Nurainun R. Hambali - F5512520083');
console.log('3. Syifa Inayah - F5512530104');
console.log('4. Safitri - F5512530119');

const http = require('http');
const fs = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { buildSchema, graphql } = require('graphql');

const PORT = 3000;
const DATA_FILE = path.join(__dirname, 'data', 'destinations.json');
const REGION_FILE = path.join(__dirname, 'data', 'regions.json');
const KEY_FILE = path.join(__dirname, 'data', 'api-keys.json');
const USER_FILE = path.join(__dirname, 'data', 'users.json');

const TOKEN_SECRET = process.env.TOKEN_SECRET;
const MASA_TOKEN = 3600;
const V1_BERAKHIR = '2027-06-30T00:00:00Z';
const percobaanLogin = new Map();

if (!TOKEN_SECRET) {
  console.error('TOKEN_SECRET belum diatur. Jalankan: node --env-file=.env server.js');
  process.exit(1);
}

// ---------- helper respons ----------
function kirimJSON(res, status, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8')
  });
  res.end(body);
}

function kirimError(res, status, pesan) {
  kirimJSON(res, status, { error: pesan });
}

// ---------- helper data ----------
async function bacaData() {
  const isi = await fs.readFile(DATA_FILE, 'utf8');
  return JSON.parse(isi);
}

async function simpanData(data) {
  await fs.writeFile(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
}

async function bacaRegions() {
  const isi = await fs.readFile(REGION_FILE, 'utf8');
  return JSON.parse(isi);
}

// ---------- helper request ----------
function buatError(status, pesan) {
  const err = new Error(pesan);
  err.status = status;
  return err;
}

function bacaBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (potongan) => {
      raw += potongan;
    });
    req.on('end', () => {
      if (!raw.trim()) {
        return reject(buatError(400, 'Body request tidak boleh kosong'));
      }
      try {
        resolve(JSON.parse(raw));
      } catch (e) {
        reject(buatError(400, 'Format JSON tidak valid'));
      }
    });
    req.on('error', () => reject(buatError(400, 'Gagal membaca body request')));
  });
}

// ---------- keamanan ----------
async function periksaApiKey(req) {
  const kunci = req.headers['x-api-key'];
  if (!kunci) {
    throw buatError(401, 'API key tidak disertakan. Kirim melalui header x-api-key');
  }
  const isi = await fs.readFile(KEY_FILE, 'utf8');
  const pemilik = JSON.parse(isi).find((k) => k.key === kunci);
  if (!pemilik) {
    throw buatError(401, 'API key tidak dikenal');
  }
  return pemilik;
}

function samaAman(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function passwordCocok(passwordInput, user) {
  const hashInput = crypto.scryptSync(passwordInput, user.salt, 32).toString('hex');
  return samaAman(hashInput, user.passwordHash);
}

function keBase64Url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

function tandaTangan(teks) {
  return crypto.createHmac('sha256', TOKEN_SECRET).update(teks).digest('base64url');
}

function buatToken(user) {
  const header = keBase64Url({ alg: 'HS256', typ: 'JWT' });
  const sekarang = Math.floor(Date.now() / 1000);
  const payload = keBase64Url({
    sub: user.id,
    username: user.username,
    role: user.role,
    iat: sekarang,
    exp: sekarang + MASA_TOKEN
  });
  const isi = `${header}.${payload}`;
  return `${isi}.${tandaTangan(isi)}`;
}

function bacaToken(token) {
  const bagian = token.split('.');
  if (bagian.length !== 3) {
    throw buatError(401, 'Format token tidak valid');
  }
  const [header, payload, sig] = bagian;
  const sigBenar = tandaTangan(`${header}.${payload}`);
  if (!samaAman(sig, sigBenar)) {
    throw buatError(401, 'Tanda tangan token tidak valid');
  }
  const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  const sekarang = Math.floor(Date.now() / 1000);
  if (!data.exp || data.exp < sekarang) {
    throw buatError(401, 'Token sudah kedaluwarsa');
  }
  return data;
}

function bacaPengguna(req) {
  const auth = req.headers.authorization;
  if (!auth) return null;
  if (!auth.startsWith('Bearer ')) {
    throw buatError(401, 'Format Authorization harus Bearer <token>');
  }
  return bacaToken(auth.slice(7).trim());
}

function wajibLogin(pengguna) {
  if (!pengguna) {
    throw buatError(401, 'Anda belum login. Kirim token melalui header Authorization');
  }
  return pengguna;
}

function wajibRole(pengguna, daftarRole) {
  wajibLogin(pengguna);
  if (!daftarRole.includes(pengguna.role)) {
    throw buatError(403, `Role ${pengguna.role} tidak berhak melakukan tindakan ini`);
  }
  return pengguna;
}

// ---------- logika destinasi ----------
async function periksaDestinasi(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw buatError(400, 'Data destinasi harus berupa object');
  }

  const kurang = ['name', 'category'].filter(
    (field) => typeof input[field] !== 'string' || input[field].trim() === ''
  );
  if (kurang.length > 0) {
    throw buatError(400, `Field wajib belum diisi: ${kurang.join(', ')}`);
  }

  const regionId = Number(input.regionId);
  const regions = await bacaRegions();
  if (!regions.some((r) => r.id === regionId)) {
    throw buatError(400, 'regionId wajib diisi dengan id region yang tersedia');
  }

  return {
    name: input.name.trim(),
    category: input.category.trim(),
    regionId: regionId
  };
}

async function buatDestinasi(input) {
  const bersih = await periksaDestinasi(input);
  const data = await bacaData();
  const idBaru = data.length === 0 ? 1 : Math.max(...data.map((d) => d.id)) + 1;
  const item = { id: idBaru, ...bersih };
  data.push(item);
  await simpanData(data);
  return item;
}

async function perbaruiDestinasi(id, input) {
  const idNum = Number(id);
  if (!Number.isInteger(idNum) || idNum <= 0) {
    throw buatError(400, 'Format ID destinasi tidak valid');
  }
  const data = await bacaData();
  const index = data.findIndex((d) => d.id === idNum);
  if (index === -1) {
    throw buatError(404, `Destinasi dengan id ${idNum} tidak ditemukan`);
  }
  const bersih = await periksaDestinasi(input);
  data[index] = { id: idNum, ...bersih };
  await simpanData(data);
  return data[index];
}

async function hapusDestinasiData(id) {
  const idNum = Number(id);
  if (!Number.isInteger(idNum) || idNum <= 0) {
    throw buatError(400, 'Format ID destinasi tidak valid');
  }
  const data = await bacaData();
  const index = data.findIndex((d) => d.id === idNum);
  if (index === -1) {
    throw buatError(404, `Destinasi dengan id ${idNum} tidak ditemukan`);
  }
  data.splice(index, 1);
  await simpanData(data);
  return true;
}

// ---------- versi ----------
async function bentukKeluar(versi, item) {
  if (versi === 'v2') {
    return item;
  }
  const regions = await bacaRegions();
  const region = regions.find((r) => r.id === item.regionId);
  return {
    id: item.id,
    name: item.name,
    region: region ? region.name : null,
    category: item.category
  };
}

async function bentukMasuk(versi, input) {
  if (versi === 'v2' || input === null || typeof input !== 'object') {
    return input;
  }
  const regions = await bacaRegions();
  const region = regions.find((r) => r.name === input.region);
  if (!region) {
    throw buatError(400, 'region wajib diisi dengan nama region yang tersedia');
  }
  return {
    name: input.name,
    category: input.category,
    regionId: region.id
  };
}

// ---------- handler REST ----------
async function daftarDestinasi(req, res, url, versi) {
  let data = await bacaData();
  const kategori = url.searchParams.get('category');
  if (kategori) {
    data = data.filter((item) => item.category.toLowerCase() === kategori.toLowerCase());
  }
  // Eksperimen 1: non-breaking query parameter regionId khusus /v2
  if (versi === 'v2') {
    const regionIdParam = url.searchParams.get('regionId');
    if (regionIdParam !== null && regionIdParam.trim() !== '') {
      const targetRegionId = Number(regionIdParam);
      if (!Number.isInteger(targetRegionId) || targetRegionId <= 0) {
        return kirimError(res, 400, 'Parameter regionId harus berupa bilangan bulat positif');
      }
      data = data.filter((item) => item.regionId === targetRegionId);
    }
  }
  const hasil = [];
  for (const item of data) {
    hasil.push(await bentukKeluar(versi, item));
  }
  kirimJSON(res, 200, hasil);
}

async function detailDestinasi(req, res, id, versi) {
  const data = await bacaData();
  const item = data.find((d) => d.id === id);
  if (!item) {
    return kirimError(res, 404, `Destinasi dengan id ${id} tidak ditemukan`);
  }
  kirimJSON(res, 200, await bentukKeluar(versi, item));
}

async function tambahDestinasi(req, res, versi, prefixLokasi) {
  const input = await bentukMasuk(versi, await bacaBody(req));
  const item = await buatDestinasi(input);
  res.setHeader('Location', `${prefixLokasi}/${item.id}`);
  kirimJSON(res, 201, await bentukKeluar(versi, item));
}

async function ubahDestinasi(req, res, id, versi) {
  const body = await bacaBody(req);
  const data = await bacaData();
  const index = data.findIndex((d) => d.id === id);
  if (index === -1) {
    return kirimError(res, 404, `Destinasi dengan id ${id} tidak ditemukan`);
  }
  const bersih = await periksaDestinasi(await bentukMasuk(versi, body));
  data[index] = { id: id, ...bersih };
  await simpanData(data);
  kirimJSON(res, 200, await bentukKeluar(versi, data[index]));
}

async function hapusDestinasi(req, res, id) {
  await hapusDestinasiData(id);
  res.writeHead(204);
  res.end();
}

async function tanganiRegions(req, res, segmen) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return kirimError(res, 405, `Method ${req.method} tidak didukung pada endpoint ini`);
  }
  const regions = await bacaRegions();
  if (segmen.length === 1) {
    return kirimJSON(res, 200, regions);
  }
  const item = regions.find((r) => r.id === Number(segmen[1]));
  if (!item) {
    return kirimError(res, 404, `Region dengan id ${segmen[1]} tidak ditemukan`);
  }
  kirimJSON(res, 200, item);
}

async function tanganiLogin(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return kirimError(res, 405, 'Endpoint /login hanya menerima method POST');
  }
  const input = await bacaBody(req);
  const lengkap = input !== null && typeof input.username === 'string' && typeof input.password === 'string';
  if (!lengkap) {
    return kirimError(res, 400, 'Body harus memuat username dan password');
  }

  const username = input.username.trim();
  const sekarangMs = Date.now();
  const catatan = percobaanLogin.get(username) || { gagal: 0, blokirSampai: 0 };
  if (catatan.blokirSampai > sekarangMs) {
    const sisaDetik = Math.ceil((catatan.blokirSampai - sekarangMs) / 1000);
    return kirimError(res, 429, `Terlalu banyak percobaan login gagal. Coba lagi dalam ${sisaDetik} detik`);
  }

  let users = [];
  try {
    users = JSON.parse(await fs.readFile(USER_FILE, 'utf8'));
  } catch {
    users = [];
  }

  const user = users.find((u) => u.username === username);
  if (!user || !passwordCocok(input.password, user)) {
    const gagalBaru = catatan.gagal + 1;
    if (gagalBaru >= 3) {
      percobaanLogin.set(username, { gagal: 0, blokirSampai: sekarangMs + 60 * 1000 });
      return kirimError(res, 429, `Login gagal 3 kali berturut-turut. Akun ${username} diblokir selama 60 detik`);
    }
    percobaanLogin.set(username, { gagal: gagalBaru, blokirSampai: 0 });
    return kirimError(res, 401, 'Username atau password salah');
  }

  percobaanLogin.delete(username);
  kirimJSON(res, 200, {
    token: buatToken(user),
    tokenType: 'Bearer',
    expiresIn: MASA_TOKEN
  });
}

async function tanganiMe(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return kirimError(res, 405, 'Endpoint /me hanya menerima method GET');
  }
  const pengguna = wajibLogin(bacaPengguna(req));
  const sekarang = Math.floor(Date.now() / 1000);
  kirimJSON(res, 200, {
    id: pengguna.sub,
    username: pengguna.username,
    role: pengguna.role,
    sisaMasaBerlakuDetik: Math.max(0, pengguna.exp - sekarang)
  });
}

// ---------- graphql: schema ----------
const schema = buildSchema(`
  type Destination {
    id: ID!
    name: String!
    category: String
    region: Region
  }

  type Region {
    id: ID!
    name: String!
    weather: Weather
    destinations: [Destination]
  }

  type Weather {
    temperature: Float
    humidity: Float
    windSpeed: Float @deprecated(reason: "Gunakan field windSpeedKmh")
    windSpeedKmh: Float
    time: String
  }

  type Query {
    destinations(category: String): [Destination]
    destination(id: ID!): Destination
    regions: [Region]
    region(id: ID!): Region
  }

  type Mutation {
    createDestination(name: String!, category: String!, regionId: ID!): Destination
    updateDestination(id: ID!, name: String!, category: String!, regionId: ID!): Destination
    deleteDestination(id: ID!): Boolean
  }
`);

// ---------- fungsi pelengkap GraphQL ----------
async function ambilCuaca(region) {
  const url = 'https://api.open-meteo.com/v1/forecast'
    + `?latitude=${region.latitude}&longitude=${region.longitude}`
    + '&current=temperature_2m,relative_humidity_2m,wind_speed_10m'
    + '&timezone=Asia/Makassar';

  const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
  if (!res.ok) {
    throw new Error(`Open-Meteo menjawab dengan status ${res.status}`);
  }
  const hasil = await res.json();
  const kecepatan = hasil.current.wind_speed_10m;
  return {
    temperature: hasil.current.temperature_2m,
    humidity: hasil.current.relative_humidity_2m,
    windSpeed: kecepatan,
    windSpeedKmh: kecepatan,
    time: hasil.current.time
  };
}

function lengkapiRegion(region) {
  return {
    ...region,
    weather: () => ambilCuaca(region),
    destinations: async () => {
      const data = await bacaData();
      return data.filter((d) => d.regionId === region.id).map(lengkapiDestinasi);
    }
  };
}

function lengkapiDestinasi(item) {
  return {
    ...item,
    region: async () => {
      const regions = await bacaRegions();
      const found = regions.find((r) => r.id === item.regionId);
      return found ? lengkapiRegion(found) : null;
    }
  };
}

// ---------- graphql: resolver ----------
const resolver = {};

resolver.destinations = async (args) => {
  let data = await bacaData();
  if (args && typeof args.category === 'string' && args.category.trim() !== '') {
    const target = args.category.trim().toLowerCase();
    data = data.filter((d) => d.category.toLowerCase() === target);
  }
  return data.map(lengkapiDestinasi);
};

resolver.destination = async (args) => {
  const data = await bacaData();
  const item = data.find((d) => d.id === Number(args.id));
  if (!item) throw new Error(`Destinasi dengan id ${args.id} tidak ditemukan`);
  return lengkapiDestinasi(item);
};

resolver.regions = async () => {
  const regions = await bacaRegions();
  return regions.map(lengkapiRegion);
};

resolver.region = async (args) => {
  const regions = await bacaRegions();
  const item = regions.find((r) => r.id === Number(args.id));
  if (!item) throw new Error(`Region dengan id ${args.id} tidak ditemukan`);
  return lengkapiRegion(item);
};

resolver.createDestination = async (args, context) => {
  wajibRole(context.pengguna, ['admin', 'editor']);
  const item = await buatDestinasi(args);
  return lengkapiDestinasi(item);
};

resolver.updateDestination = async (args, context) => {
  wajibRole(context.pengguna, ['admin', 'editor']);
  const item = await perbaruiDestinasi(args.id, args);
  return lengkapiDestinasi(item);
};

resolver.deleteDestination = async (args, context) => {
  wajibRole(context.pengguna, ['admin']);
  return hapusDestinasiData(args.id);
};

// ---------- graphql: handler ----------
async function tanganiGraphQL(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return kirimError(res, 405, `Method ${req.method} tidak didukung pada endpoint ini`);
  }
  const pengguna = bacaPengguna(req);
  const body = await bacaBody(req);
  if (typeof body.query !== 'string' || body.query.trim() === '') {
    return kirimError(res, 400, 'Field query wajib diisi');
  }
  const hasil = await graphql({
    schema: schema,
    source: body.query,
    rootValue: resolver,
    contextValue: { pengguna: pengguna },
    variableValues: body.variables
  });
  kirimJSON(res, 200, hasil);
}

// ---------- router ----------
async function router(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const segmen = url.pathname.split('/').filter(Boolean);

  const aplikasi = await periksaApiKey(req);
  console.log(`  aplikasi: ${aplikasi.client}`);

  if (segmen.length === 1 && segmen[0] === 'login') {
    return tanganiLogin(req, res);
  }

  if (segmen.length === 1 && segmen[0] === 'me') {
    return tanganiMe(req, res);
  }

  if (segmen.length === 1 && segmen[0] === 'graphql') {
    return tanganiGraphQL(req, res);
  }

  // Mendukung URI Versioning (/v1/..., /v2/...) dan Header Versioning (x-api-version: 1 atau 2)
  let versi = '';
  let alamat = segmen;
  let prefixLokasi = '';

  if (segmen[0] === 'v1' || segmen[0] === 'v2') {
    versi = segmen[0];
    alamat = segmen.slice(1);
    prefixLokasi = `/${versi}/destinations`;
  } else {
    const headerVer = req.headers['x-api-version'];
    if (headerVer === '1' || headerVer === '2') {
      versi = `v${headerVer}`;
      alamat = segmen;
      prefixLokasi = '/destinations';
    } else {
      return kirimError(
        res,
        400,
        'Versi API belum ditentukan. Gunakan awalan URI /v1 atau /v2, atau kirim header x-api-version bernilai 1 atau 2'
      );
    }
  }

  if (versi === 'v1') {
    res.setHeader('Sunset', new Date(V1_BERAKHIR).toUTCString());
  }

  if (versi === 'v2' && alamat[0] === 'regions' && alamat.length <= 2) {
    return tanganiRegions(req, res, alamat);
  }

  if (alamat[0] !== 'destinations' || alamat.length > 2) {
    return kirimError(res, 404, 'Endpoint tidak ditemukan');
  }

  if (alamat.length === 1) {
    if (req.method === 'GET') return daftarDestinasi(req, res, url, versi);
    if (req.method === 'POST') {
      wajibRole(bacaPengguna(req), ['admin', 'editor']);
      return tambahDestinasi(req, res, versi, prefixLokasi);
    }
    res.setHeader('Allow', 'GET, POST');
    return kirimError(res, 405, `Method ${req.method} tidak didukung pada endpoint ini`);
  }

  const id = Number(alamat[1]);
  if (!Number.isInteger(id) || id <= 0) {
    return kirimError(res, 400, 'Format ID harus berupa bilangan bulat positif');
  }

  if (req.method === 'GET') return detailDestinasi(req, res, id, versi);
  if (req.method === 'PUT') {
    wajibRole(bacaPengguna(req), ['admin', 'editor']);
    return ubahDestinasi(req, res, id, versi);
  }
  if (req.method === 'DELETE') {
    wajibRole(bacaPengguna(req), ['admin']);
    return hapusDestinasi(req, res, id);
  }

  res.setHeader('Allow', 'GET, PUT, DELETE');
  return kirimError(res, 405, `Method ${req.method} tidak didukung pada endpoint ini`);
}

// ---------- server ----------
const server = http.createServer(async (req, res) => {
  console.log(`${new Date().toISOString()} ${req.method} ${req.url}`);
  try {
    await router(req, res);
  } catch (err) {
    const status = err.status || 500;
    const pesan = status === 500 ? 'Terjadi kesalahan pada server' : err.message;
    if (status === 500) console.error(err);
    kirimError(res, status, pesan);
  }
});

server.listen(PORT, () => {
  console.log(`Server Praktikum 6 berjalan di http://localhost:${PORT}`);
});
