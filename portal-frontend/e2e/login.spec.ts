import { test, expect } from '@playwright/test';

test.describe('Authentication and Landing Flow', () => {
  test('should successfully redirect to Keycloak, log in with dev credentials, and access the dashboard', async ({ page, context }) => {
    // Force a clean logged-out state
    await context.clearCookies();
    await page.goto('about:blank');
    await page.goto('/');

    // 2. Wait for the redirect to Keycloak's login-actions endpoint (the
    // authorization endpoint 302s there once it needs to render a form)
    await page.waitForURL(/\/login-actions\/authenticate/);

    // 3. Fill in the login form
    // Keycloak's default theme uses id="username" (accepts the email since
    // the realm has loginWithEmailAllowed, Keycloak's default) and id="password"
    await page.fill('#username', 'dev@vdi.local');
    await page.fill('#password', 'password');

    // 4. Click the login button
    // Keycloak's default theme uses id="kc-login" on the submit button
    await page.click('#kc-login');

    // 5. Wait for redirect back to callback, and then to dashboard root
    await page.waitForURL(/\/callback\?code=/);
    await page.waitForURL(/\/$/);

    // 6. Assert that we successfully reached the Dashboard
    const brandHeader = page.locator('h1.brand-logo');
    await expect(brandHeader).toBeVisible();
    await expect(brandHeader).toHaveText('Kube-VDI Portal');

    const sessionsTitle = page.locator('h2', { hasText: 'Vos Sessions Virtuelles Interactives' });
    await expect(sessionsTitle).toBeVisible();
  });
});
