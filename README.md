# NexTalk

## Start locally

```sh
npm install
npm start
```

Open `http://localhost:3001`. Accounts are stored in `data/accounts.json` as salted scrypt hashes. The `data/` directory is private and excluded from version control.

## Enable HTTPS for phones and LAN calls

Browsers require a secure origin for camera and microphone access. Use a certificate trusted by each device and set both environment variables before starting the server:

```powershell
$env:TLS_KEY_PATH = 'C:\path\to\privkey.pem'
$env:TLS_CERT_PATH = 'C:\path\to\fullchain.pem'
npm start
```

Then open the printed `https://` address from each device. A self-signed certificate must be installed and trusted on the phone; a certificate for a public hostname is usually easier to use than one for a LAN IP.

Accounts can be stored at a different path with `ACCOUNT_DB_PATH`.

## Calls and screen sharing

Open a contact chat and use the phone or video icon in the chat header to start a call. During a call, use the microphone, camera, speaker, and hang-up controls at the bottom of the call screen. Hover over a control to see its label; the controls also have accessible labels for assistive technology.

For a dedicated share flow, sign in and open **Screen Share** from the left navigation or the sidebar action. Search the online contacts and choose **Share screen**. The browser asks which display to share. The existing screen-share button in a contact chat is also available.

### Remote mouse and keyboard control

Remote control is optional and requires the Windows helper on the computer being shared. Run it from the project folder in a second terminal:

```powershell
npm run remote-agent
```

For an app opened from another origin, allow that exact origin before launching the helper:

```powershell
$env:NEXTALK_ORIGINS = 'https://chat.example.com'
npm run remote-agent
```

After screen sharing begins, NexTalk creates an eight-digit access code that expires after five minutes. Give the code to the contact in the call; they enter it and request control. Mouse and keyboard input starts only after the screen owner approves the request. Either person can stop control, and ending the share closes the control session. A new screen-control session gets a new code.

The helper binds only to `127.0.0.1:3011` on the screen owner's computer. It reports the computer name and current LAN addresses for identification. Share the primary display for accurate pointer mapping. Remote control currently works on Windows, and calls from other devices require HTTPS.

## Consent-based Windows remote control

After signing in, open **Screen Share** from the left navigation or the sidebar action. Choose an online contact to start a dedicated one-to-one screen-share call; the existing chat share button remains available too.

Screen sharing can include mouse and keyboard control when the screen owner runs the Windows helper on that same computer. In a second terminal on the screen owner's computer, run:

```powershell
npm run remote-agent
```

If NexTalk is opened from a LAN address or HTTPS hostname, allow that exact browser origin before starting the helper:

```powershell
$env:NEXTALK_ORIGINS = 'https://chat.example.com'
npm run remote-agent
```

For two computers, install this project and Node.js on the screen owner's computer and run the helper there. The helper binds only to `127.0.0.1:3011`; the NexTalk server relays approved input to the owner's browser, which forwards it to the local helper. The helper prints the computer name and detected LAN addresses for identification.

During a one-to-one screen share, NexTalk creates a fresh eight-digit code that expires after five minutes. The screen owner shares that code with the contact, then approves the request in NexTalk. The code is replaced for each new screen-control session, and either person can stop control at any time. The owner should share the primary display for pointer coordinates to line up correctly. Remote control is Windows-only; accessing NexTalk from another device requires HTTPS.
