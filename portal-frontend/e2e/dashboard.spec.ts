import { test, expect } from '@playwright/test';

test.describe('Dashboard Navigation and Secrets Management', () => {
  // Run login before each test
  test.beforeEach(async ({ page }) => {
    await page.goto('/');
    const loginInput = page.locator('#login');
    const dashboardHeader = page.locator('h2', { hasText: 'Vos Sessions Virtuelles Interactives' });
    await expect(loginInput.or(dashboardHeader)).toBeVisible({ timeout: 15000 });
    if (await loginInput.isVisible()) {
      await loginInput.fill('dev@vdi.local');
      await page.fill('#password', 'password');
      await page.click('button[type="submit"]');
      await page.waitForURL(/\/callback\?code=/);
      await page.waitForURL(/\/$/);
    }
  });

  test('should navigate through all tabs successfully', async ({ page }) => {
    // 1. Verify we start on VDI tab
    await expect(page.locator('h2', { hasText: 'Vos Sessions Virtuelles Interactives' })).toBeVisible();

    // 2. Go to Tâches Batch
    await page.click('#tab-batch');
    await expect(page.locator('h2', { hasText: 'Gestionnaire de Calculs Batch' })).toBeVisible();

    // 3. Go to Personnalisation (custom image build)
    await page.click('#tab-build');
    await expect(page.locator('h2', { hasText: 'Mes Images Personnalisées' })).toBeVisible();

    // 4. Go to Fichiers (File explorer)
    await page.click('#tab-files');
    await expect(page.locator('h2', { hasText: 'Explorateur de fichiers' })).toBeVisible();
    await expect(page.locator('text=📁 .config')).toBeVisible({ timeout: 15000 });

    // 5. Go back to Sessions VDI
    await page.click('#tab-vdi');
    await expect(page.locator('h2', { hasText: 'Vos Sessions Virtuelles Interactives' })).toBeVisible();
  });

  test('should create and delete a secret under Configuration tab', async ({ page }) => {
    // 1. Go to Configuration tab
    await page.click('#tab-config');
    await expect(page.locator('h2', { hasText: 'Gestionnaire des Secrets (Secrets Manager)' })).toBeVisible();

    const secretName = `test-secret-${Date.now()}`;
    const secretValue = 'test-value-12345';

    // 2. Fill the secret creation form
    await page.fill('input[placeholder="Ex: git-ssh-key"]', secretName);
    await page.selectOption('select', 'env');
    await page.fill('textarea[placeholder="Collez la clé SSH ou la valeur sensible ici..."]', secretValue);

    // 3. Submit the secret form
    await page.click('button:has-text("Enregistrer le secret")');

    // 4. Verify presence of the secret in list
    // Secret lists are loaded asynchronously. Wait for our code element.
    const secretCodeElement = page.locator('code', { hasText: secretName });
    await expect(secretCodeElement).toBeVisible({ timeout: 10000 });

    // 5. Delete the secret
    // Find the item container containing the secret code, then click the "Supprimer" button inside it
    const secretItem = page.locator('div', { has: secretCodeElement }).first();
    const deleteButton = secretItem.locator('button:has-text("Supprimer")');
    await deleteButton.click();

    // 6. Verify that the secret disappears from the list
    await expect(secretCodeElement).not.toBeVisible({ timeout: 10000 });
  });
});
