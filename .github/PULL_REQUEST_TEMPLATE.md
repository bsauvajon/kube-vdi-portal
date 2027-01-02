## Issue liée

Closes #

## Changement

Ce qui change (pour l'utilisateur, l'opérateur ou le mainteneur) et pourquoi.

## Tests

Commandes exécutées et résultats : `go test -race ./...`, `golangci-lint run`,
`npm run lint` / `npm run build` (frontend et/ou operator),
`make validate-production-packaging`. Préciser ce qui a été vérifié à la main.

## Points d'attention pour la revue

Risques, migrations, choix discutables, zones à regarder en priorité.

## Checklist

- [ ] Une issue est liée ci-dessus (`Closes #N`) — le check CI « Issue linked » le vérifie
- [ ] Les commentaires CodeRabbit sont traités (corrigés, ou réponse argumentée) et les conversations résolues
- [ ] CI verte
- [ ] Documentation mise à jour si le comportement change
- [ ] `src/types/shared.ts` non édité à la main (régénéré via `make generate-types` si le contrat change)
