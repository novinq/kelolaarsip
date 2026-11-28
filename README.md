# Pangkalan

Database arsip berbasis Excel dengan panel masa simpan.

## Isi
- `index.html`: seluruh situs (satu file). Berjalan sendiri tanpa server. Fitur akun tidak aktif bila dibuka tanpa folder `api`.
- `api/`: fungsi server untuk daftar, masuk, dan simpan data.
- `vercel.json`: header keamanan.

## Memasang di Vercel
1. Unggah semua isi folder ini ke repositori GitHub, lalu impor di Vercel.
2. Di proyek Vercel buka Storage, tambahkan Upstash Redis (Marketplace), lalu hubungkan ke proyek. Variabel `KV_REST_API_URL` dan `KV_REST_API_TOKEN` (atau `UPSTASH_REDIS_REST_URL` dan `UPSTASH_REDIS_REST_TOKEN`) terisi otomatis.
3. Deploy ulang. Tanpa langkah 2, akun otomatis dinonaktifkan dan situs tetap berfungsi.

## Keamanan
- Password di-hash dengan scrypt (N=32768, r=8) dan garam acak. Password asli tidak pernah disimpan atau dicatat.
- Sesi memakai cookie `__Host-pk` (HttpOnly, Secure, SameSite=Strict), berlaku 7 hari. Token sesi disimpan sebagai hash.
- Percobaan masuk dibatasi: 8 kegagalan per username dan 30 per alamat IP dalam 15 menit. Pendaftaran dibatasi 8 per jam per IP.
- Semua permintaan API butuh header `X-PK` dan Origin yang sama (perlindungan CSRF). Respons tidak di-cache.
- Satu pengguna hanya bisa membaca dan menulis datanya sendiri. Tidak ada ID yang dikirim dari klien.
- Tidak ada fitur lupa password. Pengguna perlu menyimpan password sendiri.
- Data disimpan terkompresi di Redis. Enkripsi saat disimpan mengikuti penyedia Redis (Upstash).
