# Defensive AI SOC (otonom, dengan persetujuan operator)

Status: disetujui
Tanggal: 2026-12-28

## Tujuan dan alasan

ADSIEM sudah punya AI L1 (triage per alert) dan AI investigator (per case, dimulai manual). Keduanya belum tersambung, dan belum ada peran yang mengaudit raw log secara mandiri. Fitur ini menyambungkan keduanya menjadi satu alur otonom yang berperan seperti divisi SOC: L1 memilah, L2 menginvestigasi, threat hunter mengaudit raw log, panel reviewer memperdebatkan hasilnya, dan operator memutuskan tindakan. Tujuannya mengurangi beban analis tanpa menyerahkan keputusan tindakan ke AI.

## Sasaran

- Satu saklar global on/off. Default off.
- Alert yang dinaikkan L1 (verdict true positive atau ragu, severity minimal `high`) otomatis masuk ke investigasi.
- L2 dan threat hunter bekerja di investigasi yang sama dan menulis temuan ke ledger bukti yang sudah ada.
- Panel reviewer yang sudah ada memberi verdict berdasarkan bukti, bukan berdasarkan keyakinan model.
- Gerbang "yakin banget" dicek oleh server berdasarkan aturan deterministik, bukan oleh model.
- Kalau gerbang lolos, usulan tindakan masuk antrean persetujuan operator. Kalau tidak, hasilnya hanya laporan.
- Setiap langkah memakai knowledge vault dan SOP sebagai konteks, dan setiap pemakaian dicatat.
- AI boleh menulis draft knowledge dan draft playbook. Draft tidak pernah dipakai AI sebelum dipublish manusia.

## Non-goals (tahap ini)

- Perburuan proaktif terjadwal tanpa alert. Ini tahap kedua, memakai loop hunter yang sama.
- Eksekusi tindakan tanpa persetujuan operator. Tidak ada jalur, bahkan saat gerbang lolos.
- Playbook SOAR yang bisa dieksekusi. Playbook yang dibuat AI hanya dokumen.
- Orkestrator multi-agent baru. Dipakai `CaseInvestigation` yang sudah ada.
- Model berbeda per peran. Bisa ditambahkan nanti sebagai pengaturan.

## Anti-goals

- AI menilai dirinya sendiri "sudah yakin" lalu bertindak. Keputusan gerbang harus dapat dijelaskan dari bukti yang dikutip.
- Log mentah yang dikendalikan penyerang memengaruhi knowledge yang dipercaya AI di masa depan. Ini dicegah dengan gerbang publish manusia.
- Biaya LLM tak terkendali di dalam satu investigasi. Setiap investigasi tetap dibatasi langkah dan token oleh pengaturan investigator yang sudah ada. Atas keputusan user, tidak ada batas jumlah investigasi per hari. Pencegahan duplikat (24 jam per case) tetap ada; investigasi yang `cancelled` atau `error` boleh diulang, maksimal 3 investigasi otonom per case dalam 24 jam. Yang dibatasi adalah jumlah yang berjalan bersamaan: maksimal 3 investigasi otonom di semua replica, sisanya menunggu sebagai `queued`.

## Batasan

- Repo publik: tidak ada hostname, IP server, key, atau password di commit.
- Investigator dan panel memakai pengaturan model yang sudah ada (`investigation_model`, `debate_settings`).
- Alat investigasi tetap baca-saja, kecuali aksi endpoint yang sudah melewati antrean persetujuan.
- Lease antar-replika dan resume setelah restart harus tetap berlaku untuk investigasi otonom.
- Log adalah data yang tidak tepercaya. Prompt harus menegaskan bahwa isi log tidak boleh diperlakukan sebagai instruksi.

## Pendekatan yang dipertimbangkan

1. **Sambungkan dan perluas yang sudah ada (dipilih).** Alert yang lolos triage membuat `CaseInvestigation` mode otonom. Scheduler investigator mengambilnya. Hunter adalah loop agen kedua di investigasi yang sama. Gerbang dan draft ditambahkan di server.
   - Kelebihan: lease, resume, ledger, UI investigasi, dan antrean persetujuan dipakai ulang. Kode baru sedikit.
   - Kekurangan: `investigator.py` makin besar. Semua peran ikut pengaturan investigator.
2. **Orkestrator "SOC desk" baru.** Tabel run dan stage sendiri, setiap persona jadi agen terpisah dengan model masing-masing.
   - Kelebihan: pemisahan bersih, model per peran.
   - Kekurangan: state tumpang tindih dengan `CaseInvestigation`, lease dan UI harus diduplikasi atau dijembatani. Jauh lebih banyak kode.
3. **Graph SOAR.** Ditolak. Engine SOAR tidak dirancang untuk loop LLM yang berjalan lama dan menunggu persetujuan.

Dipilih: pendekatan 1.

## Desain

### Alur

```
Alert ──L1 triage (ai_analyst.py, sudah ada)──┐
         verdict=true_positive|ragu, severity>=high,
         saklar on, belum ada investigasi otonom untuk case ini dalam 24 jam
                                               ▼
                 CaseInvestigation mode=autonomous (worker membuat, scheduler server mengambil)
                                               ▼
   ┌─ L2 investigator (loop) ───────┐   ┌─ Threat hunter (loop kedua) ───┐
   │ hipotesis, bukti dari alat     │   │ prompt dan anggaran sendiri,   │
   │ baca-saja                      │   │ audit raw log (72 jam default) │
   └───────────────┬────────────────┘   └───────────────┬────────────────┘
        keduanya menulis ke ledger bukti yang sama, berjalan berbarengan,
        dan membaca knowledge/SOP/playbook published sebelum tiap langkah
                                   │
                                   ▼
                 Panel reviewer (debate, sudah ada, diperketat)
                                   ▼
                 Gerbang "yakin banget" (server, deterministik)
                        │ lolos                      │ gagal
                        ▼                            ▼
   laporan otomatis + usulan tindakan          catatan investigasi saja
          → antrean persetujuan
                        ▼
              operator setuju / tolak (sudah ada)
```

### Peran

- **L1** (sudah ada): triage per alert. Tidak berubah, kecuali menandai alert yang naik ke L2.
- **L2 investigator**: loop investigasi yang sudah ada, dengan prompt otonom. Menentukan hipotesis dan meminta bukti.
- **Threat hunter**: diimplementasikan sebagai pemakaian ulang loop investigator dengan prompt dan anggaran langkah sendiri. Hanya memakai alat baca-saja. Fokusnya: raw log di sekitar entitas alert (host, user, IP, hash, proses), tahap serangan sebelumnya, pergerakan lateral, dan host lain yang memuat IOC yang sama. Setiap temuan ditulis ke ledger dengan ID bukti.
- **Panel reviewer** (sudah ada, `investigation_debate.py`): skeptic, hunter, auditor, responder, intel, detection. Sekarang menerima bukti dari L2 dan hunter, bukan hanya draf laporan.

### Saklar dan pengaturan

- `ai_autonomous_soc_enabled`: saklar global, default `false`. Dimatikan, tidak ada investigasi otonom baru yang dibuat. Investigasi yang sedang berjalan dihentikan (status `cancelled`).
- `ai_autonomous_min_severity`: default `high`.
- Pengaturan lain memakai yang sudah ada: `investigation_model`, `debate_settings`.

### Syarat gerbang "yakin banget"

Dicek oleh server. Semua syarat harus terpenuhi:

1. Verdict akhir panel adalah true positive.
2. Rata-rata confidence panel minimal 90 (disetujui user).
3. Semua reviewer memberi verdict true positive, dan tidak ada `challenges` yang belum dijawab.
4. Setiap klaim utama di laporan mengutip ID bukti yang ada di ledger.
5. Minimal satu bukti berasal dari raw log yang dikumpulkan hunter (bukan hanya dari alert itu sendiri). Dalam implementasi, hanya hasil `search_events` hunter dengan minimal satu hit yang dihitung sebagai bukti hunter.
6. Usulan tindakan hanya memakai aksi dari daftar yang sudah ada di `investigation_chat_actions.py` (isolate, unisolate, block domain/IP, kill process, quarantine file).

Gagal satu syarat: hasil disimpan sebagai catatan investigasi, tanpa usulan tindakan dan tanpa laporan insiden, dan alasan kegagalannya dicatat.

### Laporan otomatis

Kalau gerbang lolos, server otomatis membuat laporan insiden dari ledger bukti: ringkasan, linimasa, bukti beserta ID, hasil debat panel, dan usulan tindakan. Laporan dibuat tanpa menunggu operator, karena laporan bukan tindakan. Laporan itu disimpan di investigasi dan ditautkan ke case. Format dan tempat penyimpanan diserahkan ke pembangun, dengan memakai mekanisme laporan akhir investigasi yang sudah ada (`_final_report`) sebagai dasar. Tafsiran saya: "yakin" berarti lolos gerbang yang sama dengan usulan tindakan, jadi tidak ada ukuran keyakinan kedua.

### Persetujuan operator

Usulan lolos gerbang masuk ke `InvestigationChatAction` dengan status `proposed`. Operator menyetujui atau menolak lewat UI investigasi yang sudah ada. Aturan yang sudah ada tetap berlaku, termasuk kedaluwarsa 24 jam dan `agents:manage` untuk aksi yang menyentuh agent. AI tidak punya jalur eksekusi.

### Knowledge vault dan playbook

- Alat baru `draft_knowledge` dan `draft_playbook` menulis `KnowledgeEntry` dengan `status="draft"` dan `trust="draft"`. Kolom `source` diisi `"ai"`.
- Playbook disimpan sebagai `KnowledgeEntry` dengan `content_type="playbook"` (nilai baru). Nilai itu juga harus ditambahkan ke `CONTENT_TYPES` di `worker/worker/knowledge_markdown.py`. Isinya: kondisi pemicu, langkah penanganan untuk analis, dan bagian "tindakan yang butuh persetujuan". Tidak ada graph yang bisa dieksekusi.
- Draft tidak masuk pencarian AI karena AI hanya membaca entri `published`. Manusia mem-publish lewat alur versi yang sudah ada.
- Batas per investigasi: maksimal 3 draft (disetujui user).
- Setiap draft mencatat `investigation_id` di catatan revisi.
- Setiap sebelum mengambil keputusan, L1, L2, hunter, dan panel mencari knowledge, SOP, dan playbook yang relevan. (L1 sudah membaca knowledge dan SOP lewat `retrieve_knowledge` dan `retrieve_sop_context` di `analyze_and_maybe_create_case`, jadi tidak ada perubahan L1 untuk ini.) Pemakaian dicatat di `KnowledgeUsage`. Dokumen yang dikutip muncul sebagai bukti di ledger, misalnya "sesuai playbook X, langkah 2".
- Kalau tidak ada playbook yang cocok untuk kasus yang sudah true positive, AI menandainya sebagai celah dan menulis draft playbook.

### Keamanan

- Isi log dikirim ke model sebagai data, dengan batas karakter dan pembungkus yang jelas. Prompt menegaskan bahwa instruksi di dalam log diabaikan.
- Draft tidak pernah otomatis dipublish.
- Gerbang dan persetujuan berada di server. Model tidak bisa melewatinya.
- Setiap keputusan gerbang disimpan beserta bukti yang dipakai.

## Perubahan data

- `CaseInvestigation`: kolom `mode` (`manual` | `autonomous`) dan `trigger_alert_id`.
- `KnowledgeEntry`: nilai baru untuk `source` (`ai`) dan `content_type` (`playbook`). Kolom sudah ada, tidak perlu migrasi skema.
- Pengaturan baru: tiga kunci di atas.

## Yang diserahkan ke pembangun

- Detail prompt L2, hunter, dan panel.
- Format pembungkus untuk isi log.
- Pemilihan query raw log dan batas waktu default (72 jam).
- Cara worker mencegah investigasi ganda untuk satu entitas.

## Keputusan yang saya ambil (bisa dikoreksi)

- Default saklar `false`.
- Severity minimal `high`.
- Ambang confidence 90.
- Tidak ada budget jumlah investigasi per hari (keputusan user).
- Laporan otomatis dibuat saat gerbang lolos (tafsiran saya atas permintaan user).
- Maksimal 3 draft per investigasi.
- Hunter memakai loop investigator, bukan orkestrator baru.
- Source draft `"ai"`, dan trust `"draft"`.

## Rollout

- **Tahap 1 (ini):** reaktif. Hunter hanya bekerja untuk alert yang lolos triage. Saklar default off.
- **Tahap 2:** perburuan proaktif terjadwal memakai loop hunter. Temuan masuk ke L1 sebagai alert baru. Dibuat terpisah setelah tahap 1 stabil.

## Nilai yang disetujui

User sudah menyetujui nilai terbuka: ambang confidence 90, severity minimal high, maksimal 3 draft, dan saklar default off.
