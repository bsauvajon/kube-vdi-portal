import { test, expect } from '@playwright/test';

test.describe('VDI Session, Customization and Batch Job Integration Flows', () => {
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

  test('should create, trigger start, and delete a VDI session', async ({ page }) => {
    // Set higher timeout for VM provisioning, boot, shutdown, and teardown states
    test.setTimeout(60000);

    // 1. Open the "Nouvelle Session" modal
    await page.click('button:has-text("Nouvelle Session")');
    await expect(page.locator('h2', { hasText: 'Nouvelle Session VDI' })).toBeVisible();

    const sessionName = `playwright-session-${Date.now()}`;
    
    // 2. Fill in the VDI creation form
    await page.fill('input[placeholder="ma-session-dev"]', sessionName);
    await page.selectOption('select', { index: 0 }); // Select the first available base profile
    await page.locator('label', { hasText: 'Niveau de ressources' }).locator('..').locator('select').selectOption('standard');

    // 3. Submit and create
    await page.click('button:has-text("Créer la session")');

    // 4. Verify it appears in the list in stopped state
    const sessionCard = page.locator('h3', { hasText: sessionName }).locator('..').locator('..');
    await expect(sessionCard).toBeVisible();
    await expect(sessionCard.locator('span', { hasText: 'ARRÊTÉE' }).first()).toBeVisible();

    // 5. Trigger the Start action
    await sessionCard.locator('button:text-is("Démarrer")').click();

    // 6. Wait for the session to be fully started (DÉMARRÉE)
    await expect(sessionCard.locator('span', { hasText: 'DÉMARRÉE' }).first()).toBeVisible({ timeout: 30000 });

    // 7. Clean up by stopping and deleting the session
    const stopButton = sessionCard.locator('button:has-text("Arrêter")');
    await expect(stopButton).toBeVisible();
    await stopButton.click();

    // If there are running batch jobs, a confirmation modal appears
    const confirmStopButton = page.locator('button:has-text("Confirmer l\'arrêt")');
    try {
      await confirmStopButton.waitFor({ state: 'visible', timeout: 3000 });
      await confirmStopButton.click();
    } catch {
      // Modal did not appear, which is fine
    }

    // Wait for the session to transition back to ARRÊTÉE
    await expect(sessionCard.locator('span', { hasText: 'ARRÊTÉE' }).first()).toBeVisible({ timeout: 30000 });

    const deleteButton = sessionCard.locator('button:has-text("Supprimer")');
    await deleteButton.click();

    // Verify it disappears from the list
    await expect(sessionCard).not.toBeVisible({ timeout: 30000 });
  });

  test('should submit a customization recipe (custom image builder)', async ({ page }) => {
    // 1. Navigate to Customization tab
    await page.click('#tab-build');

    // Click "+ Nouvelle Recette" to open the creation form
    await page.click('button:has-text("Nouvelle Recette")');
    
    // Wait for the creation form environment loading state to complete
    await page.waitForSelector('input[placeholder="Ex : Python Data Science + PyTorch"]');
    await expect(page.locator('h2', { hasText: 'Créer une Recette de Personnalisation' })).toBeVisible();

    const recipeName = `playwright-recipe-${Date.now()}`;

    // 2. Fill the recipe creation form
    await page.fill('input[placeholder="Ex : Python Data Science + PyTorch"]', recipeName);
    // Select the first available base profile in the dropdown to override the invalid 'golang-dev-standard' default
    await page.selectOption('select', { index: 0 });

    // 3. Toggle a whitelisted package snippet (e.g. Git CLI)
    const gitSnippet = page.locator('span', { hasText: 'Git CLI' }).first();
    await expect(gitSnippet).toBeVisible({ timeout: 10000 });
    await gitSnippet.click();

    // 4. Submit the recipe
    await page.click('button[type="submit"]:has-text("Enregistrer la recette")');

    // 5. Verify success feedback
    await expect(page.locator('div', { hasText: `Recette "${recipeName}" enregistrée` }).last()).toBeVisible({ timeout: 10000 });
  });

  test('should submit a new Batch Job', async ({ page }) => {
    // 1. Navigate to Batch tab
    await page.click('#tab-batch');
    await expect(page.locator('h2', { hasText: 'Gestionnaire de Calculs Batch' })).toBeVisible();

    // 2. Open the "Nouveau Calcul Batch" modal
    await page.click('button:has-text("Nouveau Calcul Batch")');
    await expect(page.locator('h2', { hasText: 'Nouveau Calcul Batch' })).toBeVisible();

    const batchName = `playwright-batch-${Date.now()}`;
    const batchDisplayName = `Playwright Batch ${Date.now()}`;

    // 3. Fill in the batch form
    await page.fill('input[placeholder="train-resnet-v1"]', batchName);
    await page.fill('input[placeholder="Entraînement ResNet v1"]', batchDisplayName);
    await page.fill('input[placeholder="python train.py --epochs 100"]', 'echo "Hello from Playwright"');
    
    // Choose Standard resource preset
    await page.click('button:has-text("Standard")');

    // 4. Submit the job
    await page.click('button[type="submit"]:has-text("Soumettre le job")');

    // 5. Verify the job is added to the ledger list
    const jobRow = page.locator('tr', { has: page.locator('div', { hasText: batchDisplayName }) }).first();
    await expect(jobRow).toBeVisible({ timeout: 10000 });

    // 6. Delete the job
    const deleteButton = jobRow.locator('button:has-text("Supprimer")');
    await deleteButton.click();

    // Verify it disappears from the list
    await expect(jobRow).not.toBeVisible({ timeout: 10000 });
  });
});
