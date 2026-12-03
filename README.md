# API Destinasi Wisata Sulawesi Tengah — Kelompok 7 (Praktikum 6)

Repository ini berisi implementasi RESTful API dan GraphQL dengan dukungan **API Versioning** serta pengelolaan versi menggunakan **Git & GitHub**.

## Prasyarat
- Node.js versi **20.6** ke atas (mendukung `--env-file=.env`).
- Package eksternal hanya `graphql` (tanpa framework tambahan).

## File yang Harus Dibuat Sendiri Setelah Clone
Karena alasan keamanan, file berikut sengaja dikecualikan melalui `.gitignore`:
1. **`.env`** — Buat sejajar dengan `server.js`, berisi:
   ```env
   TOKEN_SECRET=ganti-dengan-kalimat-rahasia-milik-anda-sendiri
   ```
2. **`data/api-keys.json`** — Daftar API key client, misalnya:
   ```json
   [
     { "client": "Aplikasi Wisata Sulteng (Android)", "key": "sulteng-mobile-7f3a9c21" },
     { "client": "Website Dinas Pariwisata", "key": "sulteng-web-b84d1e06" }
   ]
   ```
3. **`data/users.json`** — Dibuat otomatis menggunakan skrip `buat-user.js`:
   ```powershell
   node buat-user.js admin tadulako2026 admin
   node buat-user.js editor kaledo2026 editor
   ```

## Cara Menjalankan Server
```powershell
npm.cmd install
node --env-file=.env server.js
```

## Daftar Versi API yang Tersedia
1. **URI Versioning (`/v1` dan `/v2`):**
   - **`/v1/destinations`**: Format lama (`region` berupa string nama daerah). Berstatus **deprecated** dan mengirimkan header `Sunset: Wed, 30 Jun 2027 00:00:00 GMT`.
   - **`/v2/destinations` & `/v2/regions`**: Format baru (`regionId` berupa angka ID region). Mendukung filter `?category=` dan `?regionId=`.
2. **Header Versioning (`x-api-version: 1` atau `2`):**
   - Alamat tanpa awalan versi (misalnya `/destinations/1`) dilayani sesuai nilai header `x-api-version`.
3. **GraphQL (`POST /graphql`):**
   - Endpoint tunggal tanpa nomor versi; field lama `Weather.windSpeed` ditandai `@deprecated` dan digantikan oleh `Weather.windSpeedKmh`.

## Jadwal Penghentian Versi v1
Layanan `/v1` akan tetap aktif hingga **30 Juni 2027 (`2027-06-30T00:00:00Z`)** sesuai nilai header `Sunset` sebelum dinonaktifkan secara permanen.
