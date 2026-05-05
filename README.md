# URBE Build Verifier

URBE generated dosyalarını izole bir çalışma dizinine yazıp build/test/lint komutlarını sırayla çalıştıran doğrulama servisi.

## Endpointler

- `GET /health`
- `POST /verify`

`POST /verify` HMAC ile korunur:

- `X-URBE-Signature`
- `X-URBE-Timestamp`

İmza formatı:

```text
hex(hmac_sha256(raw_json_body + "|" + timestamp, URBE_INTERNAL_HMAC_SECRET))
```

## Çalıştırma

```bash
cd build-verifier
npm test
node server.js
```

## Beklenen Request

```json
{
  "task_id": "URBE-123",
  "stage": "frontend",
  "runtime": "node",
  "files": [
    { "path": "package.json", "content": "{...}" },
    { "path": "src/index.js", "content": "console.log('ok')" }
  ],
  "commands": ["npm ci", "npm run build", "npm test"],
  "timeout_seconds": 300
}
```

## Notlar

- Her request için ayrı geçici dizin kullanılır.
- Çalıştırılan komutlar sıralıdır; ilk non-zero exit ile akış durur.
- `evidence_hash`, dosya içerikleri ve step sonuçlarının SHA-256 özetidir.
- Daha sıkı izolasyon için bu servis ayrı container/VM üzerinde koşturulmalıdır.
