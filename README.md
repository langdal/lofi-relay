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

> **Already running a copy deployed before 2026-12-15?** The update workflow
> itself changed that day (its checkout step is pinned to a fixed version, and
> a run now lists the files an update changes before it commits). The **Update
> relay** run cannot change workflow files, so copy
> [`.github/workflows/update.yml`](.github/workflows/update.yml) into your copy
> by hand (on GitHub: open that file in your copy, press the pencil, paste,
> commit). Everything else updates as usual.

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
4. **Choose a setup code.** The deploy form should ask for `SETUP_CODE`. Make
   up a long code of **at least 16 characters** (a sentence of several
   unrelated words works well) and **write it down**; a shorter code is
   refused just like the placeholder. It is the key to your relay's
   admin page. You can type it into the form again later but you cannot read it
   back. If the form shows `replace-with-your-own-long-code`, replace it: the
   relay refuses that code. If the form does not ask at all, carry on and set
   the code after step 6 (see "If the deploy did not ask for a setup code"
   below).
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
10. **Make sure the household is encrypted.** This relay only accepts
    encrypted households; it refuses a household that is not encrypted, and
    the app then cannot connect. Encryption is chosen when a household is
    created and cannot be switched on later, so if yours is not encrypted,
    make a new one: in Vinsamling go to **Indstillinger, then Skift kælder,
    then Opret vinkælder** and tick **Kryptér kælderen**; in Prepper go to
    **Indstillinger, then Skift husstand, then Opret husstand** and tick
    **Kryptér husstanden**. Write down the recovery code the app then shows.
    To check an existing one, open **Indstillinger, then Avanceret**: the
    **Kryptering** card says "Krypteret" or "Ikke krypteret".
11. **Connect the app.** In the app go to **Indstillinger, then Tilslut
    server**, paste the relay address and the household code, and confirm.
    Your data starts syncing. Add other family members' phones from the app's
    own invite feature.

## The recovery code

The app gives you a **recovery code** when you create an encrypted household.
Keep it somewhere safe, on paper or in a password manager. Nobody, including
the relay, can read your data without it, and nobody can help you if it is
lost.

The relay already supports getting back in with the recovery code alone, after
every device is lost. **The apps do not use that yet**; support is coming in a
later version. Until then, keep at least one device connected: a new or
replacement phone joins with an invitation made by a phone that is still in the
household (the app's own invite feature). If the last device is lost, the
relay alone cannot let you back in yet.

**Removing a device does not shut out a person who knows the recovery code**
(or still has the household's key on a device). The recovery code lets them
claim a new device and replace the household's recovery proof, so they can
come back after being removed. To really exclude someone, make a new
household (with a new recovery code) and move to it, and press **Reset
recovery** for the old household on the admin page.

## The free plan and its limits

Cloudflare's free plan is generous for a family. Each day it allows roughly
100,000 requests and 100,000 database writes to your relay, and 5 GB of storage
in total. Each household on this relay can store up to 500 MiB, its
records and photos together. Photos stop at 95% of that, so the last 5% is
kept for the household's text: when the photos have filled it up, new photos
wait but your changes keep syncing.

If a daily limit runs out, the relay simply stops answering until the counters
reset at midnight UTC (that is 01:00 or 02:00 in Denmark). Nothing is lost and
nothing is billed. The apps keep working on your phone and sync again when the
relay is back. The admin page shows how close you are to the limits as an
estimate; for the exact numbers open your Cloudflare dashboard. Its request
count is the relay's internal (Durable Object) requests, the ones the daily
limit counts: saving one change costs about three, reading one about two.

Anyone who knows your relay's address can use up a day's budget: every
request costs a Worker request, and most, even ones the relay refuses, also a
Durable Object request. Nothing is exposed by that, but syncing stops until
the counters reset. The remedy lies outside the relay: put it on your own
domain and add Cloudflare's free rate-limiting rule (in the Cloudflare
dashboard, under your domain's **Security, then WAF, then Rate limiting
rules**).

## If the deploy did not ask for a setup code

Until a setup code is set, the relay is locked: the admin page refuses every
code and no household can be created. Nobody else can use it in the meantime.
To set the code:

1. Open <https://dash.cloudflare.com> and sign in.
2. Go to **Workers & Pages**, then **lofi-relay**, then **Settings**, then
   **Variables and Secrets**.
3. Press **Add**, choose the type **Secret**, name it `SETUP_CODE`, enter your
   code of at least 16 characters (write it down) and press **Deploy**. A
   shorter code keeps the relay locked.
4. Carry on with step 7 above.

## If you are locked out of the admin page

Lost your passkeys? Change the setup code and register a new passkey with it:

1. Open <https://dash.cloudflare.com> and sign in.
2. Go to **Workers & Pages**, then **lofi-relay**, then **Settings**, then
   **Variables and Secrets**.
3. Edit `SETUP_CODE`, enter a new code of at least 16 characters (write it
   down) and save.
4. Open `/admin` again, enter the new code, and register a new passkey.

Changing the setup code does not touch anyone's data or devices.

## Updating

The deploy button puts a copy of the relay in your own GitHub account. To bring
in a newer version, open that copy on GitHub, choose **Actions**, pick **Update
relay** in the list on the left and press **Run workflow**. The relay rebuilds
itself in a minute or two. The run's **Show what the update changes** step
lists the files the update changes, before anything is committed. GitHub may ask you to enable Actions on your copy
the first time; press the green button to allow it.

The update replaces the relay's code with the latest version. Any edits you made
to your copy's files are overwritten, except your relay's name and any custom
domain in `wrangler.jsonc`, which are kept. Your data is not touched. If a future
update ever changes the update workflow itself, this README will say so at the
top, with the file to copy by hand.

## If Cloudflare is gone: export and restore (technical)

This is the worst case, for when the Cloudflare account itself is lost. In
every other case the way back is a surviving device on the live relay.

On the admin page every household has an **Export** link. It downloads one
`.tar` file with the household's data, still encrypted, and no passwords or
device keys. Download one now and then and keep it somewhere safe; it is
unreadable without the household's recovery code.

Loading an export back needs the Node relay from the home-collection
repository (the project Vinsamling and Prepper live in). **That repository is
not public yet.** Until it is, keep your exports and your recovery code, and
[open an issue](https://github.com/langdal/lofi-relay/issues) if you need a
household restored: the maintainer can run the steps below for you.

For whoever has a checkout of it, on a computer with Node 22:

1. Download the export from the admin page.
2. In the checkout, with that relay stopped, import the archive.
   `RELAY_STORAGE_DIR` is where the relay keeps its data and `SETUP_SECRET` a
   secret of your choosing:

   ```
   RELAY_STORAGE_DIR=<dir> SETUP_SECRET=<secret> \
     npm start -w prepper-relay -- import <archive.tar> [--app prepper]
   ```

   For the wine app use `wines-relay` instead of `prepper-relay`, here and
   below. The command prints the household's id.
3. Make a recovery link, with `RELAY_PUBLIC_URL` set to the address the relay
   will be reached at:

   ```
   RELAY_STORAGE_DIR=<dir> SETUP_SECRET=<secret> RELAY_PUBLIC_URL=https://your.host \
     npm start -w prepper-relay -- recover --space <id printed by import>
   ```

4. Start the relay with the same `RELAY_STORAGE_DIR` and `SETUP_SECRET`
   (`npm start -w prepper-relay`; the repository's `apps/prepper/AGENTS.md`
   lists the other settings).
5. Open the recovery link on a phone and type the recovery code.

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
