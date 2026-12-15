import { expect, test } from "@playwright/test";

test("register a passkey, sign out and in again, make a household code and see the household", async ({ page }) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });

  await page.goto("/admin");
  // First visit: no passkey exists, so the page asks for the setup code.
  await page.fill("#setup-code", "wrong-code");
  await page.click("#register");
  await expect(page.locator("#msg")).toHaveText("Wrong setup code.");
  await page.fill("#setup-code", "e2e-setup-code-long");
  await page.click("#register");
  await expect(page.getByRole("heading", { name: "Households" })).toBeVisible();

  await page.click("#sign-out");
  await expect(page.locator("#sign-in")).toBeVisible();
  await page.click("#sign-in");
  await expect(page.getByRole("heading", { name: "Passkeys" })).toBeVisible();
  // The session is the __Host- cookie on Path=/, and the browser accepted it.
  const session = (await page.context().cookies()).find((c) => c.name === "__Host-lofi_admin");
  expect(session).toMatchObject({ path: "/", httpOnly: true, secure: true, sameSite: "Strict" });

  await page.click("#new-code");
  const code = (await page.locator("#household-code").textContent())!;
  expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);

  const space = crypto.randomUUID();
  const boot = await page.evaluate(
    async ({ code, space }) => {
      const r = await fetch("/bootstrap", { method: "POST", body: JSON.stringify({ secret: code, cellar: space, encrypted: true, app: "prepper" }) });
      return r.status;
    },
    { code, space },
  );
  expect(boot).toBe(200);

  await page.reload();
  const card = page.locator(`[data-household="${space}"]`);
  await expect(card).toBeVisible();
  await expect(card).toContainText("prepper");
  await expect(card).toContainText(space.slice(0, 8));
});
