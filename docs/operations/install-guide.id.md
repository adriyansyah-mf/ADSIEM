# Panduan Instalasi ADSIEM (lengkap)

## Pendahuluan

Panduan ini membawa Anda dari server kosong sampai dashboard ADSIEM bisa dibuka di browser. Ada
dua cara instalasi:

| Topologi | Jumlah server | Cara install | Cocok untuk |
|----------|---------------|--------------|-------------|
| `single` | 1 server menjalankan semuanya | Docker Compose (Bagian A) | Pilot, lingkungan kecil sampai menengah |
| `scale`  | 1 node **data** + 1 atau lebih node **app** | Installer `installer/adsiem` (Bagian B) | Ratusan endpoint, ingest dan worker perlu ditambah |
| `ha`     | - | Belum didukung di rilis ini | - |

Kedua topologi bisa dijalankan **tanpa Docker** (runtime `native`): semua layanan menjadi unit
systemd di host. Lihat [Bagian C](#bagian-c-native-tanpa-docker).

Semua alamat di dokumen ini adalah contoh dokumentasi: `192.0.2.x` (RFC 5737) dan
`adsiem.example.test`. Ganti dengan alamat server Anda.

Referensi teknis (bahasa Inggris) ada di [multi-node-install.md](multi-node-install.md). Panduan ini
adalah versi langkah demi langkahnya.

### Ringkasan langkah (scale)

| # | Langkah | Di mana | Perintah utama | Bagian |
|---|---------|---------|----------------|--------|
| 1 | Siapkan setiap node: Docker, kernel, NTP, user sudo, firewall | Setiap node | `sysctl`, `timedatectl` | B.2 |
| 2 | Siapkan controller dan kunci SSH | Controller | `ssh-copy-id` | B.3 |
| 3 | Bangun dan periksa bundle offline | Mesin berinternet, lalu controller | `scripts/build-bundle.sh` | B.4 |
| 4 | Buat inventory dan vault | Controller | `installer/adsiem init` | B.5 |
| 5 | Periksa semua node | Controller | `installer/adsiem preflight` | B.6 |
| 6 | Install | Controller | `installer/adsiem install --bundle ...` | B.7 |
| 7 | Cek status | Controller | `installer/adsiem status` | B.8 |
| 8 | Percayai CA, buka dashboard, ganti password admin | Komputer admin | browser | B.9 |
| 9 | Arahkan agent | Endpoint | installer agent | B.10 |

### Checklist sebelum install

- [ ] Semua node memakai OS yang didukung dan memenuhi CPU, RAM, dan disk minimum.
- [ ] Docker Compose versi 2.21 atau lebih baru di setiap node.
- [ ] `vm.max_map_count` = 262144 di node data, dan tetap berlaku setelah reboot.
- [ ] Jam semua node tersinkron (NTP).
- [ ] User SSH yang sama ada di semua node, punya sudo, dan bisa login dari controller tanpa password.
- [ ] Port di tabel firewall (B.2.6) terbuka antar node, dan port 80/443 node app terbuka untuk klien.
- [ ] Bundle sudah ada di dalam folder checkout di controller, dan hash `images.tar` cocok dengan manifest.
- [ ] Sudah ditentukan alamat (IP atau nama DNS) yang akan dipakai agent dan browser.
- [ ] Ada tempat aman untuk menyimpan cadangan `vault/`.

---

## Bagian A. Single server

### A.1 Persyaratan

- Linux x86_64 dengan Docker Engine 24+ dan plugin Docker Compose v2 (`docker compose`, bukan
  `docker-compose` versi lama).
- Minimal 4 vCPU, 8 GB RAM, dan 50 GB disk kosong. Tambah sesuai volume log.
- Port 80 dan 443 kosong untuk nginx. Port 514 UDP/TCP dipakai untuk syslog tanpa agent (bisa diubah
  dengan `SYSLOG_PORT`).
- `vm.max_map_count` minimal 262144 untuk Elasticsearch (lihat B.2.3).
- Jam server tersinkron (NTP).

### A.2 Ambil kode dan siapkan `.env`

```bash
git clone <url-repo> ADSIEM
cd ADSIEM
cp .env.example .env
```

Isi minimal rahasia berikut di `.env`:

```bash
JWT_SECRET=<hasil: openssl rand -hex 32>
POSTGRES_PASSWORD=<password kuat>
AGENT_ENROLLMENT_TOKEN=<token acak yang kuat>
```

Jika `POSTGRES_PASSWORD` diubah, sesuaikan juga `DATABASE_URL`.

### A.3 Sertifikat TLS

Jika punya domain yang mengarah ke server ini, pakai Let's Encrypt (certbot). Untuk jaringan internal,
buat sertifikat self-signed. Sertifikat **wajib** memuat `subjectAltName` sesuai alamat yang dipakai
klien (IP dan/atau hostname). Tanpa SAN, browser dan agent menolak sertifikatnya.

```bash
mkdir -p nginx/certs
cat > /tmp/san.cnf << 'EOF'
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no
[req_distinguished_name]
CN = 192.0.2.10
[v3_req]
subjectAltName = @alt_names
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyEncipherment, keyCertSign
[alt_names]
IP.1 = 192.0.2.10
DNS.1 = adsiem.example.test
EOF
openssl req -x509 -nodes -days 825 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout nginx/certs/key.pem -out nginx/certs/cert.pem \
  -config /tmp/san.cnf -extensions v3_req
```

> **Catatan.** Pakai kunci RSA atau ECDSA (P-256), **jangan Ed25519**. Browser di Windows dan Java
> (Elasticsearch) menolak sertifikat Ed25519.

### A.4 Jalankan

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.prod.yml ps
```

Start pertama butuh beberapa menit (build image, inisialisasi Postgres dan Elasticsearch). Tunggu
sampai semua layanan berstatus `healthy`.

### A.5 Login pertama

Buka `https://<server>` dan login dengan `admin` / `admin123`.

> **Peringatan.** Password `admin123` hanya untuk login pertama. Ganti segera di **Settings -> Users**,
> sebelum server bisa dijangkau dari jaringan lain.

Installer `installer/adsiem` tidak dipakai untuk single server: perintah `install` menolak topologi
`single`.

---

## Bagian B. Multi-node (scale)

### B.1 Cara kerja

Installer dijalankan dari satu mesin **controller** dan bekerja lewat SSH. Untuk setiap node ia:

1. merender `docker-compose.yml` dan `.env` khusus node itu;
2. menyalin proyek ke `/opt/adsiem` dan sertifikat ke `/etc/adsiem/tls`;
3. menyalakan layanan dengan Docker Compose lewat Ansible.

Ansible berjalan **di dalam image installer**. Controller cukup punya Docker, bash, dan kunci SSH yang
bisa menjangkau semua node.

- Node **data** menjalankan Postgres, Redis, Elasticsearch, dan MinIO (arsip log).
- Node **app** menjalankan server-api, worker, dashboard, nginx, dan layanan pendukungnya.

Semua node app memakai node data yang sama. Worker di setiap node app membaca antrean yang sama.
Satu node boleh menjalankan keduanya (`roles: [data, app]`).

```
             agent / browser (HTTPS 443)
                        |
          +-------------+-------------+
          |                           |
   app1 192.0.2.11             app2 192.0.2.12
   nginx, server-api,          nginx, server-api,
   worker, dashboard           worker, dashboard
          |                           |
          +------ TLS + password -----+
                        |
               data1 192.0.2.10
      Postgres 5432, Redis 6379, ES 9200, MinIO 9000
```

### B.2 Siapkan setiap node

#### B.2.1 Persyaratan per node

| Item | Syarat (dicek oleh `preflight`) |
|------|----------------------------------|
| OS | Ubuntu, Debian, RHEL, CentOS, Rocky, atau AlmaLinux |
| CPU / RAM / disk | Minimal 4 CPU, 7500 MB RAM, 50 GB kosong di `/` |
| Docker | Docker Engine dan Docker Compose **2.21 atau lebih baru** |
| Jam | Tersinkron lewat NTP (systemd-timesyncd atau chrony) |
| Node data | `vm.max_map_count` >= 262144; port 5432, 6379, 9200, 9000 kosong |
| Node app | Port 80 dan 443 kosong (atau port lain lewat `ports`, lihat B.5.2) |
| Jaringan | Setiap node bisa menjangkau port SSH node lain dan port layanan yang dipakai |

Disk 50 GB adalah batas minimum untuk lulus preflight. Untuk produksi, hitung dari volume log per hari
dikali masa simpan (misalnya 90 hari), ditambah ruang untuk arsip.

#### B.2.2 Docker

Pasang Docker dari repositori resmi Docker sesuai distro, lalu cek:

```bash
docker --version
docker compose version     # harus 2.21 atau lebih baru
sudo systemctl enable --now docker
```

#### B.2.3 Kernel (node data)

```bash
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-adsiem.conf
```

#### B.2.4 Sinkronisasi waktu

Sertifikat TLS antar node gagal divalidasi jika jam meleset. Pastikan salah satu ini menunjukkan jam
tersinkron:

```bash
timedatectl show -p NTPSynchronized      # NTPSynchronized=yes  (systemd-timesyncd)
chronyc tracking | grep 'Leap status'    # Leap status : Normal  (chrony)
```

Jika belum: `sudo timedatectl set-ntp true`, atau pasang dan aktifkan `chrony`.

#### B.2.5 User SSH dengan sudo

Pakai user yang sama di semua node (default `adsiem`), dengan sudo:

```bash
sudo useradd -m -s /bin/bash adsiem
sudo usermod -aG sudo adsiem          # RHEL/Rocky: wheel
# Opsional, supaya installer tidak meminta password sudo:
echo 'adsiem ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/adsiem
```

Jika sudo meminta password, jalankan installer dengan `ADSIEM_ASK_BECOME=1`. Installer akan meminta
password sudo sekali di awal.

#### B.2.6 Firewall

| Dari | Ke | Port |
|------|----|------|
| Controller | semua node | SSH (22 atau `ssh_port`) |
| Antar node | semua node | SSH |
| Node app | node data | 5432, 6379, 9200, 9000 |
| Agent dan browser | node app | 443 (dan 80 untuk redirect), atau `ports` |

Jaringan antara node app dan node data sebaiknya privat. Redis hanya memakai password, tanpa TLS.

### B.3 Siapkan controller

Controller bisa salah satu node atau mesin terpisah. Ia butuh Docker, bash, checkout repo ADSIEM, dan
kunci SSH.

```bash
git clone <url-repo> ADSIEM
cd ADSIEM
ssh-keygen -t ed25519            # jika belum punya kunci
ssh-copy-id adsiem@192.0.2.10    # ulangi untuk setiap node
ssh adsiem@192.0.2.10 true       # harus berhasil tanpa password
```

Folder `~/.ssh` dan `SSH_AUTH_SOCK` milik Anda diteruskan ke container installer. Jadi apa yang jalan
dengan `ssh` biasa juga jalan untuk installer.

User controller harus bisa menjalankan `docker` (anggota grup `docker`, atau jalankan dengan
`sg docker -c "..."`).

### B.4 Bundle offline

Bundle berisi semua image dan file yang dibutuhkan, jadi node tidak perlu akses internet.

#### B.4.1 Bangun bundle (di mesin yang punya internet dan Docker)

```bash
scripts/build-bundle.sh --version 1.0.0 --out dist
# arsip ke S3 milik sendiri (tanpa MinIO):
scripts/build-bundle.sh --version 1.0.0 --out dist --external-s3
```

Versi diambil dari `--version` atau file `VERSION` di root repo. Hasilnya ada di
`dist/adsiem-bundle-1.0.0/`:

- `images/images.tar`: semua image, termasuk image installer;
- `compose/`, `rules/`, `decoders/` dan file bind-mount lain;
- `manifest.json`: sha256 dan ukuran setiap file.

Jika `pull` sebuah image gagal saat build (misalnya image pihak ketiga dihapus dari registry), bundle
tidak jadi. Perbaiki referensi image di `compose/` lalu bangun ulang.

#### B.4.2 Pindahkan dan periksa bundle

Salin folder bundle ke controller, **di dalam** folder checkout repo (installer hanya me-mount folder
kerja saat ini). Lalu periksa:

```bash
sha256sum dist/adsiem-bundle-1.0.0/images/images.tar
grep -A3 '"images/images.tar"' dist/adsiem-bundle-1.0.0/manifest.json   # nilai sha256 harus sama
```

Manifest tidak ditandatangani. Ia mendeteksi file rusak, bukan pemalsuan. Ambil bundle hanya dari
sumber tepercaya.

#### B.4.3 Muat image installer

```bash
docker load -i dist/adsiem-bundle-1.0.0/images/images.tar
export ADSIEM_VERSION=1.0.0      # atau tulis 1.0.0 ke installer/VERSION
```

`ADSIEM_VERSION` memilih image `adsiem-installer:<versi>`. Tanpa versi, installer berhenti.

### B.5 Inventory dan vault

#### B.5.1 `init`

Jalankan dari root checkout:

```bash
installer/adsiem init
```

Installer bertanya topologi, user SSH, dan daftar node. Lalu ia menulis:

- `inventory.yml`: daftar node;
- `vault/`: password per layanan (`secrets.env`), CA privat (`ca/ca.key`, `ca/ca.crt`), dan satu
  sertifikat TLS per node (`nodes/<nama>/tls.crt`, `tls.key`).

CA dan sertifikat node memakai ECDSA P-256. `init` menolak menimpa `inventory.yml` yang sudah ada.

Contoh `inventory.yml` untuk 1 node data dan 2 node app:

```yaml
topology: scale
ssh_user: 'adsiem'
nodes:
  - name: 'data1'
    address: '192.0.2.10'
    roles: [data]
  - name: 'app1'
    address: '192.0.2.11'
    roles: [app]
  - name: 'app2'
    address: '192.0.2.12'
    roles: [app]
```

| Field | Arti |
|-------|------|
| `topology` | `single` atau `scale` |
| `nodes[].name` | huruf kecil, angka, tanda minus; unik |
| `nodes[].address` | IP atau hostname yang bisa dijangkau controller dan node lain. Alamat ini masuk ke SAN sertifikat node. |
| `nodes[].roles` | `data`, `app`. Scale: tepat satu node data, minimal satu node app |
| `nodes[].ssh_port` | opsional, port SSH node itu (default 22) |
| `ssh_user` | user SSH ber-sudo (default `adsiem`) |
| `ssh_key` | opsional, path kunci privat |
| `ports` | opsional (scale): port host `http` dan `https` nginx di setiap node app |
| `archive.s3` | opsional (scale): arsip ke S3 milik sendiri, bukan MinIO bawaan |
| `bundle_tag` | ditulis installer saat install dari bundle; jangan diedit |
| `vip` | diabaikan di rilis ini |

#### B.5.2 Port tidak standar (opsional)

```yaml
nodes:
  - name: 'data1'
    address: '192.0.2.10'
    roles: [data]
    ssh_port: 2201
ports:
  http: 8080
  https: 8443
```

Dengan `https` selain 443, buka dashboard di `https://<node app>:8443`, dan buka port itu di firewall.
Port data (5432, 6379, 9200, 9000) tetap di rilis ini.

#### B.5.3 Arsip ke S3 milik sendiri (opsional)

```yaml
archive:
  s3:
    endpoint: 'https://s3.example.test'   # wajib https
    bucket: 'adsiem-archive'              # harus sudah ada
    region: 'us-east-1'                   # opsional
    prefix: ''                            # opsional
    ca_file: 'certs/s3-ca.pem'            # opsional, jika S3 memakai CA privat
```

Simpan access key di `vault/archive-s3.env` (mode 0600) sebelum install:

```
ARCHIVE_S3_ACCESS_KEY=...
ARCHIVE_S3_SECRET_KEY=...
```

S3 harus mendukung penulisan bersyarat `If-None-Match: *`. Dengan `archive.s3`, MinIO tidak dijalankan
dan port 9000 tidak dicek.

#### B.5.4 Amankan vault

> **Peringatan.** `vault/` berisi semua password dan kunci CA. Jangan masukkan ke git, dan simpan
> cadangannya di tempat aman (terenkripsi). Jika kunci CA hilang, semua sertifikat node harus
> diterbitkan ulang.

Installer tidak pernah menimpa file vault yang sudah ada.

### B.6 Preflight

```bash
installer/adsiem preflight
```

Preflight memeriksa semua node tanpa mengubah apa pun:

- OS, CPU, RAM, disk;
- Docker dan Docker Compose 2.21+;
- `vm.max_map_count` di node data;
- sinkronisasi NTP;
- port yang dipakai masih kosong;
- setiap node bisa menjangkau SSH node lain;
- uji port: setiap node membuka listener sementara (maksimal 40 detik) di port yang akan dipakai, lalu
  node lain mencoba menyambung.

Perbaiki semua yang gagal sebelum lanjut. Lihat juga B.12.

### B.7 Install

```bash
installer/adsiem install --bundle dist/adsiem-bundle-1.0.0
```

Urutannya: preflight, render, node data, node app, lalu status. Di node data, store dinyalakan satu
per satu sampai sehat. Lalu job satu kali dijalankan: user Elasticsearch, dan service account MinIO.
Di node app pertama, server-api dinyalakan lebih dulu untuk menjalankan migrasi database, baru node app
lain menyusul.

Lama install bergantung pada ukuran bundle dan kecepatan disk. Menyalin dan memuat `images.tar` ke
setiap node adalah langkah terlama. Install yang lama dan terputus bisa dijalankan dari sesi yang
tahan putus:

```bash
nohup installer/adsiem install --bundle dist/adsiem-bundle-1.0.0 > install.log 2>&1 &
tail -f install.log
```

Install berhasil jika baris terakhir `PLAY RECAP` menunjukkan `failed=0` untuk setiap node dan exit
code 0. `install` aman dijalankan ulang: ia melanjutkan dan tidak menimpa vault.

> **Catatan.** Selama install, dashboard bisa membalas **502 Bad Gateway** beberapa menit. Penyebabnya,
> nginx sudah jalan sementara server-api masih start atau migrasi. Tunggu sampai install selesai.

### B.8 Cek status

```bash
installer/adsiem status
```

Perintah ini menampilkan state dan health setiap layanan di setiap node, serta alamat dashboard.
Langsung di node:

```bash
cd /opt/adsiem && sudo docker compose ps
```

### B.9 Buka dashboard

Buka `https://<alamat node app>` (contoh `https://192.0.2.11`) atau nama DNS yang mengarah ke node app.
Login `admin` / `admin123`.

> **Peringatan.** Ganti password admin segera setelah login pertama.

#### B.9.1 Percayai CA privat di browser

Sertifikat nginx diterbitkan oleh CA privat installer (`vault/ca/ca.crt`), jadi browser awalnya
menampilkan peringatan. Pasang `ca.crt` sebagai root tepercaya di komputer yang membuka dashboard.

Windows (PowerShell sebagai Administrator):

```powershell
Import-Certificate -FilePath .\ca.crt -CertStoreLocation Cert:\LocalMachine\Root
```

Atau klik dua kali `ca.crt` -> Install Certificate -> Local Machine -> Trusted Root Certification
Authorities.

Linux (Debian/Ubuntu):

```bash
sudo cp ca.crt /usr/local/share/ca-certificates/adsiem-ca.crt
sudo update-ca-certificates
```

Linux (RHEL/Rocky):

```bash
sudo cp ca.crt /etc/pki/ca-trust/source/anchors/adsiem-ca.crt
sudo update-ca-trust
```

macOS:

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt
```

Firefox memakai trust store sendiri. Impor di Settings -> Privacy & Security -> Certificates -> View
Certificates -> Authorities.

Alamat yang diketik di browser harus ada di SAN sertifikat node, yaitu nama node dan `address`-nya.
Membuka lewat alamat lain (misalnya IP NAT) memicu peringatan nama tidak cocok.

Uji dari komputer klien:

```bash
curl --cacert ca.crt https://192.0.2.11/health       # harus 200
```

### B.10 Arahkan agent

Agent dan dashboard memakai satu alamat: alamat salah satu node app, atau lebih baik nama DNS
(misalnya `adsiem.example.test`) yang diarahkan ke salah satu node app. Node app mana pun bisa
dipakai, karena semuanya memakai node data yang sama.

- Token enrollment ada di `vault/secrets.env` (`AGENT_ENROLLMENT_TOKEN`).
- Host agent harus memercayai `vault/ca/ca.crt` (lihat B.9.1).
- Langkah per platform ada di [windows-sensor.md](windows-sensor.md) dan
  [linux-sensor.md](linux-sensor.md).

Tidak ada virtual IP di rilis ini. Jika node app yang dipakai mati, agent menyimpan event di buffer
lokal. Arahkan DNS ke node app lain, dan agent mengirim ulang event yang tertunda.

### B.11 Operasi harian

#### B.11.1 Tambah node app

```bash
installer/adsiem add-node app3 192.0.2.13 --bundle dist/adsiem-bundle-1.0.0
installer/adsiem add-node app4 192.0.2.14 --ssh-port 2204 --bundle dist/adsiem-bundle-1.0.0
```

Perintah ini hanya membuat sertifikat untuk node baru (CA dan password tidak berubah), mencatat node
di `inventory.yml`, lalu menginstal node itu saja. Jika gagal, node tetap tercatat. Selesaikan dengan
`installer/adsiem install --bundle ...`. Siapkan node baru dulu seperti di B.2.

#### B.11.2 Upgrade

```bash
installer/adsiem upgrade dist/adsiem-bundle-1.1.0
installer/adsiem upgrade dist/adsiem-bundle-1.1.0 --restart-data   # juga terapkan image store baru
```

- Bundle diverifikasi dulu sebelum apa pun disentuh.
- Node app di-upgrade satu per satu. Node berikutnya baru mulai setelah semua layanan node
  sebelumnya sehat.
- Migrasi berjalan sekali, dari server-api di node app pertama.
- Di node data, image hanya dimuat. Store baru di-restart jika Anda memberi `--restart-data` dan ada
  image store yang berubah.
- Upgrade tidak menerapkan ulang konfigurasi node data. Untuk itu, jalankan `install` lagi.

#### B.11.3 Ganti sertifikat atau CA

Installer tidak pernah memperbarui sertifikat sendiri. Untuk menerbitkan ulang:

- **Sertifikat satu node** (misalnya alamat node berubah, atau sertifikat mendekati kedaluwarsa 825
  hari): pindahkan `vault/nodes/<node>/tls.crt` dan `tls.key` ke tempat cadangan, lalu jalankan
  `installer/adsiem install --bundle ...`. Sertifikat baru diterbitkan oleh CA yang sama, jadi
  browser dan agent tidak perlu diubah.
- **CA** (misalnya CA lama dari versi installer yang masih memakai Ed25519, atau kunci CA bocor):
  pindahkan `vault/ca/` **dan** semua `vault/nodes/*/` ke tempat cadangan, lalu jalankan `install`.
  Semua sertifikat diterbitkan ulang. Pasang `ca.crt` baru di browser dan host agent (B.9.1, B.10).

Saat `install` menyalin sertifikat atau CA yang berubah, layanan yang memakainya di-restart otomatis:
store di node data, server-api, dan semua layanan di node app.

> **Peringatan.** Restart ini menyebabkan jeda layanan singkat. Lakukan rotasi di jam sepi. Ingest dari
> agent tertahan di buffer agent selama jeda itu.

#### B.11.4 Cadangan

- `vault/` dan `inventory.yml` di controller: simpan salinannya di tempat aman.
- Data: Postgres dan Elasticsearch di node data. Lihat [backup-restore.md](backup-restore.md).

#### B.11.5 Mencopot instalasi

Di setiap node:

```bash
cd /opt/adsiem
sudo docker compose down          # hentikan layanan, data tetap ada
sudo docker compose down -v       # HAPUS juga semua data (tidak bisa dibatalkan)
sudo rm -rf /opt/adsiem /etc/adsiem
```

> **Peringatan.** `down -v` dan `rm -rf` menghapus semua log, alert, dan arsip di node itu secara
> permanen. Pastikan cadangan sudah ada sebelum menjalankannya.

### B.12 Troubleshooting

| Gejala | Penyebab | Solusi |
|--------|----------|--------|
| Preflight gagal di cek NTP padahal chrony jalan | chrony belum tersinkron | `chronyc tracking` harus menunjukkan `Leap status : Normal`; tunggu sinkron atau periksa sumber NTP |
| Preflight gagal di cek CPU, RAM, atau disk | Node di bawah minimum | Tambah resource; disk dihitung dari ruang kosong di `/` |
| Preflight gagal di uji port antar node | Firewall menutup port, atau probe kebetulan gagal | Buka port di B.2.6. Jika firewall sudah benar, jalankan ulang `preflight` |
| `sudo: a password is required` | sudo minta password | `ADSIEM_ASK_BECOME=1 installer/adsiem install ...`, atau aktifkan NOPASSWD |
| `bundle ... not visible` atau file tidak ditemukan | Folder bundle di luar folder kerja | Pindahkan bundle ke dalam folder checkout |
| Dashboard 502 Bad Gateway | server-api masih start atau migrasi, atau tidak bisa konek ke node data | Tunggu install selesai. Jika berlanjut: `sudo docker compose logs server-api` di node app |
| Log server-api `CERTIFICATE_VERIFY_FAILED` | CA di node app berbeda dari CA yang menerbitkan sertifikat node data | Jalankan ulang `install` supaya CA yang sama tersalin ke semua node |
| Job `es-users` atau `minio-keys` gagal dengan error x509 | Store masih menyajikan sertifikat lama setelah rotasi (installer lama) | Installer sekarang me-restart store otomatis. Manual: `cd /opt/adsiem && sudo docker compose restart` di node data |
| Browser `ERR_SSL_PROTOCOL_ERROR`, atau `curl` exit 35 | nginx masih memegang sertifikat lama, atau sertifikat Ed25519 | `sudo docker compose restart nginx` di node app. Untuk CA Ed25519, ganti CA (B.11.3) |
| Browser `NET::ERR_CERT_AUTHORITY_INVALID` | CA privat belum dipercaya | Pasang `vault/ca/ca.crt` (B.9.1) |
| Browser `ERR_CERT_COMMON_NAME_INVALID` | Alamat yang dibuka tidak ada di SAN | Buka lewat `address` di inventory, atau ubah `address` lalu terbitkan ulang sertifikat node itu |
| Elasticsearch tidak sehat, log `max virtual memory areas` | `vm.max_map_count` terlalu kecil | B.2.3 |
| Elasticsearch atau worker mati karena OOM | RAM kurang | Tambah RAM node data; ES memakai heap 1 GB plus cache OS |

Log berguna:

```bash
cd /opt/adsiem
sudo docker compose ps
sudo docker compose logs --tail=100 <layanan>
```

### B.13 Batasan rilis ini

- Tidak ada HA dan tidak ada virtual IP. Satu node data adalah titik tunggal.
- Redis tanpa TLS (hanya password). Jaga jaringan data tetap privat.
- Port data tetap (5432, 6379, 9200, 9000).
- `backup-upload` tidak berjalan di node app scale.
- Service account MinIO memakai policy root. Role client Elasticsearch mencakup index `*`.
- Upgrade tidak menerapkan ulang konfigurasi node data.

---

## Bagian C. Native (tanpa Docker)

Runtime `native` memasang semua layanan langsung di host sebagai unit systemd: PostgreSQL 16 +
pgvector, Redis 7, Elasticsearch 8.15.3, nginx dari repo distro/vendor, lalu server-api, worker,
syslog, netflow dan dashboard dibangun dari repo ini. Docker tidak diperlukan, baik di server
maupun di controller. Referensi teknis: [native-install.md](native-install.md).

### C.1 Persyaratan

- Debian 12, Ubuntu 22.04/24.04, atau RHEL/Rocky/AlmaLinux 8/9, x86_64, systemd
- 4 vCPU, 8 GB RAM, 50 GB disk (sama dengan Docker)
- Akses HTTPS keluar ke repo paket (PGDG, Elastic, packages.redis.io, nodejs.org, go.dev, GitHub).
  Bundle offline belum tersedia untuk native.
- Port 80/443 (dan 514 untuk syslog) belum dipakai. Jangan jalankan bersamaan dengan stack Docker.

### C.2 Single server

```bash
git clone <repo> && cd ADSIEM
sudo installer/native/install.sh --server-name 192.0.2.10
```

`--server-name` adalah IP atau nama yang dipakai agent untuk menghubungi server; nilainya masuk ke
sertifikat self-signed. Opsi lain: `--with-9router` (pasang 9router untuk fitur AI),
`--workers 3`, `--api-workers 4`, `--skip-agent-packages`.

Cara lain lewat installer:

```bash
installer/adsiem init      # Topology: single, ..., Runtime: native
installer/adsiem install   # menjalankan install.sh dengan sudo
```

Instalasi pertama butuh 10-20 menit. Secret dibuat sekali di `/etc/adsiem/adsiem.env` (simpan
baik-baik). Setelah selesai buka `https://192.0.2.10`, login `admin` / `admin123`, lalu segera ganti
password.

### C.3 Multi-node (scale)

Sama dengan Bagian B, dengan perbedaan:

1. Node **tidak perlu Docker** (lewati B.2.2). Kernel, waktu, user SSH dan firewall tetap seperti B.2.
2. Controller cukup punya `python3` + `python3-venv`. `./adsiem` membuat `installer/.venv` (CLI
   installer + ansible-core) saat pertama dipakai. Tidak perlu bundle atau image installer (lewati
   B.4).
3. Di `init`, jawab `native` pada pertanyaan terakhir, atau tambahkan `runtime: native` di
   `inventory.yml`:

   ```yaml
   topology: scale
   runtime: native
   ssh_user: adsiem
   nodes:
     - {name: db1,  address: 192.0.2.10, roles: [data]}
     - {name: app1, address: 192.0.2.11, roles: [app]}
   ```

4. Perintahnya:

   ```bash
   installer/adsiem preflight
   installer/adsiem install            # tanpa --bundle; opsional --with-9router, --workers N
   installer/adsiem status
   installer/adsiem add-node app2 192.0.2.12
   ```

Urutannya: node data dulu, lalu node app pertama sendirian (menjalankan migrasi skema), lalu node
app lain satu per satu. Koneksi antar node tetap TLS dengan CA privat dari vault.

### C.4 Upgrade

Perbarui kode (`git pull` atau ekstrak rilis baru), lalu:

- single: `sudo installer/native/install.sh` (atau `installer/adsiem upgrade`)
- scale: `installer/adsiem upgrade`

Installer aman dijalankan ulang: secret, sertifikat dan data tidak diubah.

### C.5 Operasi harian

```bash
systemctl list-units 'adsiem*' 'postgresql*' 'redis*' 'elasticsearch*' nginx.service
journalctl -u adsiem-server-api -u 'adsiem-worker@*' -f
sudo systemctl restart adsiem.target      # setelah mengubah /etc/adsiem/adsiem.env
```

Backup Postgres ada di `/var/lib/adsiem/backups/postgres`, snapshot Elasticsearch di
`/var/lib/adsiem/backups/elasticsearch`.

### C.6 Batasan

- Belum ada bundle offline untuk native.
- SearXNG tidak dipasang (enrichment pencarian web mati). 9router hanya dengan `--with-9router`.
- Tidak ada migrasi otomatis dari Docker ke native: dump database, hentikan stack Docker, pasang
  native, lalu restore dump.

## Lampiran. Lokasi file penting

| Lokasi | Isi |
|--------|-----|
| Controller: `inventory.yml` | Daftar node dan opsi instalasi |
| Controller: `vault/secrets.env` | Password semua layanan dan token enrollment agent |
| Controller: `vault/ca/ca.crt`, `ca.key` | CA privat (`ca.crt` dipasang di browser dan agent) |
| Controller: `vault/nodes/<node>/` | Sertifikat dan kunci TLS per node |
| Node: `/opt/adsiem/` | Proyek compose: `docker-compose.yml`, `.env` (hanya root), rules, decoders |
| Node: `/etc/adsiem/tls/` | `ca.crt`, `tls.crt`, `tls.key` yang dipakai layanan |
| Node app: `/opt/adsiem/nginx/certs/` | Sertifikat nginx (`cert.pem`, `key.pem`) |

