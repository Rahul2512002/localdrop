# LocalDrop

AirDrop-style file sharing for **any device**: Windows, Mac, Linux, Android and iPhone.
No internet, no account, nothing to install on phones. Pure Python standard library.

## How it works
Run the script on a computer. Other devices on the same Wi-Fi or hotspot open the
printed URL in a browser, enter the PIN, and send or download files.
Computers running LocalDrop also discover each other automatically.

## Usage

```bash
python3 localdrop.py                 # random 4-digit PIN
python3 localdrop.py --pin 1234      # your own PIN
python3 localdrop.py --pin none      # no PIN
python3 localdrop.py --name "My Laptop" --port 8000
```

Send from a terminal to a nearby device:

```bash
python3 localdrop.py send photo.jpg --to laptop --pin 1234
```

Optional QR code in the terminal: `pip install qrcode`

## No Wi-Fi router?
Turn on a phone or laptop hotspot (mobile data can be off) and connect the devices to it.

## Limitations
- Devices must share a network (internet is not required).
- The PIN controls access, but traffic is **not encrypted**. Use trusted networks only.
- Phones appear only as browsers; they are not listed under "Nearby devices".
- Some guest Wi-Fi networks block device-to-device traffic and UDP discovery.

## License
MIT (add a LICENSE file when you publish).
