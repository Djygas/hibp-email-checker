# HIBP Email Checker

A small batch checker for Have I Been Pwned, originally headed
`#coded by @dsncoder`. It reads addresses from `prov_mails.txt`, checks them
through the HIBP v3 API, and writes two result files:

- `slitye_mails.txt` — addresses found in breaches;
- `neslitye_mails.txt` — addresses with no breaches.

## Usage

```bash
pip install -r requirements.txt
# put one email per line into prov_mails.txt
python checker.py
```

The script asks for an HIBP API key at startup. The key is used only for
requests to `https://haveibeenpwned.com/api/v3`. It is not written to disk and
is not sent anywhere else.

## Rate limit

HIBP requires a paid API key and applies rate limits. The script waits 1.5 s
between requests and uses three workers by default.

## Optional local breach files

The `local_breaches` mode expects a `local_breaches.json` index and
`breaches/<name>.txt` files. These are optional and are not included.

## License

The source file contains the line `#coded by @dsncoder` and no license text.
This repository is a copy of the provided working folder; no license is
claimed. If you are the author, add the license you want to use.

## Security

The audit found no telemetry or exfiltration. The only network endpoint is
`haveibeenpwned.com`. Output files are ignored by git and may contain personal
data — do not commit them.
