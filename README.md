# lofi-relay

lofi-relay is a small server that you can run for free on your own Cloudflare
account. Apps such as Vinsamling (wine) and Prepper keep your data on your
phone; a relay lets your devices, and your family's devices, stay in sync with
each other. Everything is encrypted on your phone before it is sent, so the
relay only ever stores scrambled data and can never read your wine cellar or
your household. You get your own relay, nobody else's data lives on it unless
you invite them, and it needs no upkeep.

You do not need to know how to program. You need about 15 minutes and two free
accounts.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/langdal/lofi-relay)

## Set it up

1. **Create a GitHub account** at <https://github.com/signup> if you do not
   have one. GitHub is only where the relay's files are kept; Cloudflare copies
   them into your own GitHub account.
2. **Create a Cloudflare account** at <https://dash.cloudflare.com/sign-up> if
   you do not have one. The free plan is enough; you should not need to enter a
   payment card. Cloudflare will ask you to verify your email address (open the
   message it sends and press the link) before you can continue.
3. **Press the "Deploy to Cloudflare" button** above. Cloudflare asks you to
   connect your GitHub account and to confirm. Accept the defaults.
4. **Choose a setup code.** The deploy form asks for `SETUP_CODE`. Make up a
   long code (a sentence of several unrelated words works well, or ten or more
   random characters) and **write it down**. It is the key to your relay's admin
   page. You can type it into the form again later but you cannot read it back.
5. **Wait for the deploy to finish.** It takes a minute or two.
6. **Copy your relay's address.** It looks like
   `https://lofi-relay.<your-name>.workers.dev`. You will find it on the
   Cloudflare page that opens when the deploy is done (under Workers & Pages,
   then lofi-relay). A brand-new Cloudflare account may first be asked to pick a
   `workers.dev` subdomain name; the name you choose becomes part of the address.
7. **Open the admin page.** Add `/admin` to the address, for example
   `https://lofi-relay.<your-name>.workers.dev/admin`.
8. **Register a passkey.** Enter your setup code, give this device a name, and
   follow your phone's or computer's prompt (fingerprint, face or PIN). From
   now on you sign in with the passkey, not the code. You can add a passkey on
   each of your devices from the same page.
9. **Press "Make a household code".** Copy the code it shows. It is good for 7
   days and works once. Make a new one for each household that will use this
   relay.
10. **Connect the app.** In the app go to **Indstillinger, then Tilslut
    server**, paste the relay address and the household code, and confirm.
    Your data starts syncing. Add other family members' phones from the app's
    own invite feature.

## The recovery code

The app gives you a **recovery code** when you turn on encryption. Keep it
somewhere safe, on paper or in a password manager. **It alone gets you back in**
if you lose all your devices: install the app, enter the relay address and the
recovery code, and your data comes back. Nobody, including the relay, can
recover your data without it, and nobody can help you if it is lost.

## The free plan and its limits

Cloudflare's free plan is generous for a family. Each day it allows roughly
100,000 requests and 100,000 database writes to your relay, and 5 GB of storage
in total. Each household on this relay can store up to 500 MiB of photos.

If a daily limit runs out, the relay simply stops answering until the counters
reset at midnight UTC (that is 01:00 or 02:00 in Denmark). Nothing is lost and
nothing is billed. The apps keep working on your phone and sync again when the
relay is back. The admin page shows how close you are to the limits as an
estimate; for the exact numbers open your Cloudflare dashboard.

## If you are locked out of the admin page

Lost your passkeys? Change the setup code and register a new passkey with it:

1. Open <https://dash.cloudflare.com> and sign in.
2. Go to **Workers & Pages**, then **lofi-relay**, then **Settings**, then
   **Variables and Secrets**.
3. Edit `SETUP_CODE`, enter a new code (write it down) and save.
4. Open `/admin` again, enter the new code, and register a new passkey.

Changing the setup code does not touch anyone's data or devices.

## Updating

The deploy button puts a copy of the relay in your own GitHub account. To bring
in a newer version, open that copy on GitHub, choose **Actions**, pick **Update
relay** in the list on the left and press **Run workflow**. The relay rebuilds
itself in a minute or two. GitHub may ask you to enable Actions on your copy
the first time; press the green button to allow it.

The update replaces the relay's code with the latest version. Any edits you made
to your copy's files are overwritten. Your data is not touched. In the rare case
that the update workflow itself changes, the release notes will say so and you
copy that file by hand.

## If Cloudflare is gone: export and restore (technical)

This is the worst case, for when the Cloudflare account itself is lost. In
every other case the way back is the recovery code against the live relay.

On the admin page every household has an **Export** link. It downloads one
`.tar` file with the household's data, still encrypted, and no passwords or
device keys. To load it into a relay you run yourself you need a computer with
Node 22 and a checkout of the home-collection repository (the project that
Vinsamling and Prepper live in), whose Node relay is gaining an importer:

1. Download the export from the admin page.
2. In the checkout, run `npm start -w prepper-relay -- import <archive.tar>`
   (for the wine app, `wines-relay` instead of `prepper-relay`).
3. Start that relay.
4. Run `recover --space <id>` to get a recovery link.
5. Open the link and type the recovery code.

## For developers

```
npm install
npm test        # unit tests, run inside the Workers runtime
npm run dev     # local relay at http://127.0.0.1:8787 (put SETUP_CODE=... in .dev.vars)
npm run typecheck
npm run e2e     # admin page, in a browser (Playwright)
```

The wire protocol this relay speaks, including recovery, the admin API and the
export format, is described in [PROTOCOL.md](PROTOCOL.md). Copy
[.dev.vars.example](.dev.vars.example) to `.dev.vars` for local development.

Licensed under the [MIT licence](LICENSE).
