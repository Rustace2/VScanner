# VScanner — Cloudflare Workers

Aplikacja VScanner dla Cloudflare Workers z obsługą statycznych plików i API VirusTotal v3.

## Wdrożenie przez Cloudflare Workers Builds

Repozytorium musi zawierać `worker.js`, `wrangler.jsonc` oraz katalog `public/`.
- Build command: pozostaw puste
- Deploy command: `npx wrangler deploy`
- Preview command: pozostaw puste (jeśli pole jest opcjonalne)
- Preview builds: wyłączone na początek

Po pierwszym wdrożeniu dodaj sekret `VT_API_KEY` w ustawieniach Worker: Settings → Variables and Secrets → Add → Secret. Wklej klucz VirusTotal bezpośrednio w Cloudflare, nie w repozytorium ani kodzie strony. Następnie ponów deployment.

## Ważne

VScanner wyświetla wyniki VirusTotal, nie ma własnego silnika i nie gwarantuje wykrycia każdego zagrożenia. Nie przesyłaj plików prywatnych ani poufnych: próbki w standardowej usłudze VirusTotal mogą zostać udostępnione społeczności. API ma limity zapytań i warunki użycia. Limit uploadu w tym starterze wynosi 32 MB.
