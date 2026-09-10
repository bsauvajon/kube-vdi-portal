# ILM Elasticsearch pour la rétention 6 mois SNDS §7 — socle #24
# Ce fichier n'est PAS appliqué via Kustomize (pas de CRD ILM) ; il documente
# les requêtes à exécuter côté ELK après déploiement. Voir docs/audit.md § Rétention.
#
# Exécuter après que Elasticsearch soit joignable :
#
#   curl -s -X PUT "http://elasticsearch.logging.svc.cluster.local:9200/_ilm/policy/kube-vdi-audit" \
#     -H 'Content-Type: application/json' -d @- <<'JSON'
#   {
#     "policy": {
#       "phases": {
#         "hot": { "actions": {} },
#         "delete": { "min_age": "180d", "actions": { "delete": {} } }
#       }
#     }
#   }
#   JSON
#
#   curl -s -X PUT "http://elasticsearch.logging.svc.cluster.local:9200/_ilm/policy/kube-vdi-export" \
#     -H 'Content-Type: application/json' -d @- <<'JSON'
#   {
#     "policy": {
#       "phases": {
#         "hot": { "actions": {} },
#         "delete": { "min_age": "180d", "actions": { "delete": {} } }
#       }
#     }
#   }
#   JSON
#
# Vérification :
#   curl -s "http://elasticsearch.logging.svc.cluster.local:9200/_ilm/policy/kube-vdi-audit,kube-vdi-export?pretty"
#   curl -s "http://elasticsearch.logging.svc.cluster.local:9200/_cat/indices/kube-vdi-*?v"
#   # Kibana → Stack Management → Index Lifecycle Policies → kube-vdi-audit / kube-vdi-export → 180d
#
# Index templates (optionnel, si auto-création) :
#   PUT _index_template/kube-vdi-audit
#   {
#     "index_patterns": ["kube-vdi-audit-*"],
#     "template": { "settings": { "index.lifecycle.name": "kube-vdi-audit", "index.lifecycle.rollover_alias": "kube-vdi-audit" } }
#   }
