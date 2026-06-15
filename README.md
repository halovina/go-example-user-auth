# Secure Auth Service

Aplikasi layanan autentikasi (Authentication Service) yang aman dan tangguh menggunakan bahasa pemrograman **Go**. Project ini dirancang dengan prinsip **Hexagonal Architecture (Ports and Adapters)** untuk memastikan pemisahan tanggung jawab yang bersih, kemudahan pengujian (*mockability*), serta skalabilitas tinggi.

Project ini dilengkapi dengan fitur keamanan modern seperti Multi-Factor Authentication (MFA), login One-Time Password (OTP) via email, pembatasan laju request (*Rate Limiting*), penguncian akun setelah kegagalan login (*Account Lockout*), serta pemberitahuan otomatis via email jika terdapat login dari perangkat baru menggunakan *asynchronous message broker*.

---

## 🚀 Fitur Utama

- **Autentikasi JWT**: Menggunakan pasangan *Access Token* dan *Refresh Token* dengan rotasi otomatis.
- **Registrasi & Verifikasi Email**: Proses pendaftaran akun yang memerlukan verifikasi via email sebelum dapat digunakan.
- **Multi-Factor Authentication (MFA/2FA)**: Integrasi dengan Google Authenticator atau aplikasi TOTP sejenis melalui scan QR Code.
- **One-Time Password (OTP)**: Alternatif login cepat menggunakan kode OTP acak yang dikirimkan ke email.
- **Rate Limiting**: Pembatasan laju akses API berbasis Redis (misalnya 10 request per menit untuk endpoint sensitif seperti login/register) guna mencegah serangan *Brute Force*.
- **Account Lockout**: Akun pengguna akan dikunci secara otomatis selama periode tertentu setelah beberapa kali gagal melakukan login.
- **New Device Alert (Event-Driven)**: Deteksi login dari perangkat/IP baru secara *asynchronous* menggunakan **RabbitMQ** untuk mengirimkan email peringatan dini demi kenyamanan dan keamanan pengguna.
- **Mailpit Integration**: Menggunakan Mailpit sebagai mock SMTP server untuk melihat email verifikasi dan alert yang dikirimkan oleh sistem secara lokal.

---

## 🏗️ Desain Arsitektur (Hexagonal Architecture)

Project ini mengadopsi pola **Hexagonal Architecture (Ports and Adapters)**. Pola ini memisahkan logika bisnis inti (*Core Domain*) dari detail teknologi luar seperti database, broker pesan, API handler, atau pustaka pihak ketiga.

### Diagram Arsitektur

Berikut adalah visualisasi aliran data dan hubungan antar komponen dalam project ini:

```mermaid
graph LR
    subgraph Driving [Driving Adapters / Inbound]
        UI[Web UI / SPA Static Assets]
        API[HTTP Handlers & Middlewares]
    end

    subgraph Ports [Ports & Core Domain]
        subgraph Inbound [Inbound Ports]
            IUseCase[AuthUseCase Interface]
        end
        
        subgraph Domain [Core Business Logic]
            UseCase[AuthUseCase Implementation]
            Models[Domain Entities: User, LoginLog, Sessions]
        end

        subgraph Outbound [Outbound Ports]
            IRepo[UserRepository Interface]
            ICache[CacheRepository Interface]
            IBroker[EventBroker Interface]
            IMail[Mailer Interface]
        end
    end

    subgraph Driven [Driven Adapters / Outbound]
        DB[(PostgreSQL Database)]
        Cache[(Redis Cache & Session)]
        MQ[RabbitMQ Broker]
        Mail[Mailpit SMTP Server]
    end

    UI --> API
    API --> IUseCase
    IUseCase --> UseCase
    UseCase --> Models
    UseCase --> IRepo
    UseCase --> ICache
    UseCase --> IBroker
    UseCase --> IMail

    IRepo --> DB
    ICache --> Cache
    IBroker --> MQ
    IMail --> Mail
```

### Penjelasan Struktur Folder

Struktur direktori project diatur sebagai berikut:

```text
authservices/
├── cmd/
│   └── api/
│       └── main.go                 # Entrypoint aplikasi (bootstrap server, DB, cache, dll.)
├── internal/
│   ├── domain/                     # Entitas inti bisnis & logika domain murni (User, Session, LoginLog)
│   ├── ports/                      # Kontrak/Interface (Inbound & Outbound Ports)
│   ├── usecases/                   # Implementasi logika bisnis utama (AuthUseCase)
│   ├── config/                     # Pengelolaan konfigurasi environment variables (.env)
│   └── adapters/                   # Implementasi detail teknologi (Adapters)
│       ├── driving/
│       │   └── http/               # HTTP Router (go-chi), Controller, dan Middleware (JWT, Rate Limiting)
│       └── driven/
│           ├── db/                 # Repositori database PostgreSQL dengan GORM
│           ├── cache/              # Repositori cache Redis (OTP, Blacklist Token, Rate Limiter)
│           ├── broker/             # Integrasi Message Broker RabbitMQ untuk event-driven notification
│           └── notification/       # SMTP Mailer (integrasi Mailpit) dan Mock SMS
├── web/                            # Aset Web Frontend (HTML, CSS, JS) untuk UI Demo
├── Dockerfile                      # Docker file untuk containerization server Go
├── docker-compose.yml              # Konfigurasi orkestrasi seluruh infrastruktur
└── go.mod                          # Definisi modul & dependensi Go
```

---

## 🛠️ Konfigurasi Environment Variables

Aplikasi ini menggunakan file `.env` untuk mengatur konfigurasi. File konfigurasi default sudah disediakan di root direktori dengan struktur berikut:

```env
# Server Configuration
PORT=8080

# Database Configuration (Postgres)
DB_HOST=db
DB_PORT=5432
DB_USER=postgres
DB_PASSWORD=postgres
DB_NAME=authdb
DB_SSLMODE=disable

# Cache Configuration (Redis)
REDIS_HOST=cache
REDIS_PORT=6379
REDIS_PASSWORD=

# Message Broker Configuration (RabbitMQ)
RABBITMQ_URL=amqp://guest:guest@broker:5672/

# JWT Configuration
JWT_ACCESS_SECRET=your_super_secret_access_token_key_12345!
JWT_REFRESH_SECRET=your_super_secret_refresh_token_key_12345!
JWT_ACCESS_EXPIRY=15m
JWT_REFRESH_EXPIRY=168h

# SMTP Mock Mailer (Mailpit)
SMTP_HOST=mailpit
SMTP_PORT=1025
SMTP_USER=
SMTP_PASSWORD=
SMTP_FROM=no-reply@authservice.local
```

---

## ⚡ Cara Menjalankan Project

Ada dua metode utama untuk menjalankan aplikasi ini: menggunakan **Docker Compose** (sangat direkomendasikan) atau **Local Run** secara manual.

### Metode A: Menggunakan Docker Compose (Direkomendasikan)

Metode ini akan mengunduh dan menjalankan semua dependensi (Go App, PostgreSQL, Redis, RabbitMQ, Mailpit) secara otomatis dalam satu langkah terisolasi.

1. **Pastikan Docker dan Docker Compose telah terinstal dan sedang berjalan di sistem Anda.**
2. **Jalankan perintah berikut di root folder project:**
   ```bash
   docker compose up --build -d
   ```
   *Catatan: Parameter `-d` digunakan agar container berjalan di background.*
3. **Verifikasi status container:**
   ```bash
   docker compose ps
   ```
   Pastikan kelima container (`auth-app`, `auth-db`, `auth-cache`, `auth-broker`, `auth-mailpit`) berstatus `running` (sehat).

4. **Akses Layanan:**
   - **Aplikasi Web (Frontend & API)**: [http://localhost:8080](http://localhost:8080)
   - **Mailpit Dashboard (Kotak Masuk Email)**: [http://localhost:8025](http://localhost:8025)
   - **RabbitMQ Management Dashboard**: [http://localhost:15672](http://localhost:15672) (Username: `guest` | Password: `guest`)

5. **Untuk menghentikan semua container:**
   ```bash
   docker compose down -v
   ```
   *(Gunakan `-v` jika Anda juga ingin menghapus volume penyimpanan data PostgreSQL/Redis/RabbitMQ)*

---

### Metode B: Menjalankan Secara Lokal (Local Run)

Jika Anda ingin melakukan pengembangan aplikasi Go secara langsung tanpa membungkus kode Go ke dalam kontainer Docker, Anda dapat menjalankan dependensi infrastrukturnya saja di Docker.

1. **Jalankan layanan database, cache, message broker, dan mail server menggunakan Docker Compose:**
   ```bash
   docker compose up db cache broker mailpit -d
   ```
2. **Sesuaikan konfigurasi host pada file `.env` ke `localhost`:**
   Ubah nilai host berikut di file `.env` Anda agar aplikasi Go lokal dapat terhubung ke kontainer Docker:
   ```env
   DB_HOST=localhost
   REDIS_HOST=localhost
   RABBITMQ_URL=amqp://guest:guest@localhost:5672/
   SMTP_HOST=localhost
   ```
3. **Jalankan aplikasi Go:**
   ```bash
   go run cmd/api/main.go
   ```
4. **Akses Layanan:**
   - Aplikasi Web & API: [http://localhost:8080](http://localhost:8080)
   - Mailpit Dashboard: [http://localhost:8025](http://localhost:8025)

---

## 🧪 Cara Melakukan Pengujian

Pengujian pada project ini terdiri atas pengujian otomatis (*Automated Unit Testing*) dan pengujian manual (*Manual Flow Testing*).

### 1. Pengujian Otomatis (Unit Testing)

Aplikasi memiliki pengujian unit untuk memverifikasi fungsionalitas logika bisnis inti (seperti validasi format password).

- **Jalankan semua unit test dengan perintah berikut:**
  ```bash
  go test -v ./...
  ```
- **Jalankan test dengan ringkasan cakupan kode (coverage):**
  ```bash
  go test -cover ./...
  ```

---

### 2. Pengujian Aliran Manual (Manual Flow Testing)

Anda dapat melakukan verifikasi fitur-fitur keamanan aplikasi secara interaktif melalui Web UI yang disediakan:

#### A. Alur Pendaftaran & Verifikasi Email (Sign Up & Verify)
1. Buka [http://localhost:8080](http://localhost:8080) pada browser Anda.
2. Klik tab/menu **Register**, isi Email dan Password (pastikan password memenuhi kebijakan keamanan: minimal 8 karakter, terdapat huruf besar, huruf kecil, angka, dan simbol).
3. Klik tombol **Register**. Sistem akan menyimpan user baru dengan status `PENDING` dan mengirimkan email verifikasi.
4. Buka Mailpit Dashboard di [http://localhost:8025](http://localhost:8025). Anda akan melihat email baru berisi link aktivasi.
5. Klik link aktivasi di dalam email tersebut. Status pengguna akan berubah menjadi `ACTIVE`.

#### B. Alur Login & Autentikasi MFA (2FA)
1. Lakukan **Login** dengan akun yang sudah diverifikasi tadi di halaman utama.
2. Setelah berhasil masuk ke Dashboard Web UI:
   - Pilih opsi untuk setup **Multi-Factor Authentication (MFA)**.
   - Sistem akan memunculkan sebuah **QR Code** dan kunci rahasia teks (*secret key*).
   - Scan QR Code tersebut menggunakan aplikasi authenticator di ponsel Anda (seperti Google Authenticator, Authy, atau Microsoft Authenticator).
   - Masukkan 6-digit kode OTP yang tertera pada aplikasi tersebut untuk mengaktifkan MFA.
3. Lakukan **Logout** dari aplikasi.
4. Lakukan **Login kembali**. Kali ini, setelah Anda memasukkan email dan password yang benar, sistem tidak langsung meloloskan Anda ke dashboard melainkan meminta kode verifikasi MFA.
5. Masukkan kode 6-digit dari aplikasi Authenticator Anda untuk menyelesaikan proses login.

#### C. Alur Login dengan One-Time Password (OTP) via Email
1. Di halaman login, pilih opsi **Login with OTP**.
2. Masukkan alamat email Anda yang terdaftar, lalu klik **Request OTP**.
3. Buka Mailpit Dashboard [http://localhost:8025](http://localhost:8025) dan cari email terbaru yang berisi 6-digit kode OTP.
4. Salin kode OTP tersebut, masukkan ke form verifikasi OTP di Web UI, lalu klik **Verify OTP** untuk masuk ke sistem tanpa password.

#### D. Pengujian Keamanan: Rate Limiting
1. Coba lakukan request pendaftaran (*register*) atau login berulang-ulang dengan cepat secara berturut-turut (lebih dari 10 kali dalam kurun waktu 1 menit).
2. Sistem akan mendeteksi kelebihan kuota request dan memblokir request Anda sementara dengan membalas HTTP Status `429 Too Many Requests`.

#### E. Pengujian Keamanan: Account Lockout
1. Coba lakukan login dengan memasukkan password yang salah secara berturut-turut sebanyak 5 kali.
2. Pada percobaan berikutnya, sistem akan mendeteksi percobaan mencurigakan dan mengunci (*lock*) akun Anda.
3. Akun akan berstatus `LOCKED` dan tidak bisa masuk meskipun setelah itu Anda memasukkan password yang benar, sampai batas waktu penguncian berakhir (atau direset).

#### F. Pengujian Real-Time Alert Perangkat Baru (RabbitMQ Worker)
1. Login pertama kali dengan browser biasa (misalnya Google Chrome).
2. Kemudian, buka browser lain (misalnya Safari, Firefox, atau Private/Incognito Window) untuk menyimulasikan login dari perangkat/User-Agent berbeda.
3. Lakukan login menggunakan akun yang sama.
4. Sistem akan mendeteksi perbedaan informasi User-Agent/IP Address, lalu mempublikasikan pesan (*event*) ke antrean **RabbitMQ**.
5. Background worker aplikasi Go secara asinkronus akan memproses antrean tersebut dan segera mengirimkan email peringatan dini keamanan ke akun Anda.
6. Periksa kotak masuk Mailpit [http://localhost:8025](http://localhost:8025) untuk memverifikasi email peringatan *"New Device Login Alert"* tersebut.

---

## 🔒 Fitur Keamanan yang Diterapkan

- **Password Hashing**: Menggunakan algoritma **bcrypt** untuk menyimpan password pengguna dengan aman.
- **Token Claims Validation & Expiry**: Verifikasi token JWT dengan waktu kedaluwarsa yang pendek (15 menit untuk Access Token) guna meminimalkan risiko pencurian token.
- **HttpOnly Cookies**: Opsi untuk menyimpan token di dalam HTTP-only cookie guna memitigasi serangan Cross-Site Scripting (XSS).
- **Token Blacklisting**: Saat pengguna menekan tombol *Logout*, *Refresh Token* yang digunakan langsung dimasukkan ke dalam daftar hitam (*blacklist*) di Redis sehingga tidak bisa disalahgunakan lagi.
- **Clean Architecture & Separation of Concerns**: Isolasi penuh pada *business core logic* dari pustaka eksternal pihak ketiga, mempermudah pemeliharaan jangka panjang dan audit kode keamanan.
