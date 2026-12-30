# CyberGuard

CyberGuard est une maquette pédagogique locale en Python, Flask et SQLite. Les scénarios XSS, MITM et DoS restent des simulations contrôlées ; ils ne produisent aucun trafic externe et ne représentent pas des attaques réseau réelles.

## Démarrer sous Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m flask --app run run --debug
```

Le Dashboard est disponible sur `http://127.0.0.1:5000/` et le Target Lab sur `http://127.0.0.1:5000/lab/`.

## Backend disponible

Chaque événement du Target Lab passe par `cyberguard.logs.collector`, qui valide les champs, normalise le texte, écrit dans `target_lab_events`, puis appelle le moteur de règles. Les alertes et leurs liens aux événements sont conservés dans SQLite. Les alertes de simulation sont identifiées dans leur explication comme fictives ou synthétiques.

### Règles déterministes

| ID | Condition | Sévérité | Seuil |
|---|---|---|---|
| `XSS_INPUT_INDICATOR` | Motifs textuels comme `<script`, `javascript:`, attributs `on...=` ou `<iframe` dans un commentaire ou une chaîne XSS | high | 1 indicateur dans un événement |
| `MITM_SIMULATION_INDICATOR` | Métadonnées de scénario signalant une tentative fictive d’interception, de modification ou une intégrité non vérifiée | medium | 1 indicateur dans un événement |
| `DOS_SYNTHETIC_BURST` | Événements marqués `simulation=true` et `synthetic=true` | medium | 3 événements en 10 secondes |

Les valeurs DoS sont configurables dans `config.py` avec `DETECTION_DOS_THRESHOLD` et `DETECTION_DOS_WINDOW_SECONDS`. L’analyse est déterministe et n’exécute jamais les chaînes reçues.

Les alertes sont dédupliquées par empreinte unique : par événement pour XSS/MITM, par fenêtre DoS pour les rafales synthétiques. Un même événement de rafale peut être rattaché à l’alerte existante sans en créer une nouvelle. Les changements de statut sont enregistrés dans `alert_status_history`.

## Dashboard et protections présentes

Le Dashboard lit les compteurs d’événements et d’alertes, les répartitions par type, gravité et statut, ainsi que les listes récentes directement depuis SQLite. Les détails d’alerte sont visibles dans la page ; les changements de statut utilisent l’API avec le jeton CSRF de la session.

La protection XSS comprend la validation de longueur et de type déjà appliquée aux formulaires, l’échappement HTML automatique de Jinja, une CSP restrictive limitée aux ressources locales, et les attributs `HttpOnly` et `SameSite=Lax` sur le cookie de session. Le navigateur n’autorise pas les scripts ou styles inline selon la CSP. Le cookie `Secure` reste désactivé pour le serveur local HTTP et doit être activé uniquement derrière un serveur HTTPS correctement configuré. Aucun contenu HTML enrichi n’est accepté, donc aucun assainisseur HTML n’est ajouté.

Les applications de ces protections de rendu sont tracées dans `protection_actions` avec le type de menace, l’action, l’heure, le résultat et la route concernée. Cette trace correspond à l’application locale de l’encodage de sortie et de la CSP ; elle ne représente pas un blocage d’attaque observée.

Le rate limiting DoS et la protection MITM par TLS ne sont pas encore actifs. Le rapport décrit une limite par source et période, mais ne donne pas de seuil numérique ni de routes à limiter. Il recommande TLS avec validation stricte des certificats ; le projet ne contient pas de certificat ni de service distribué auquel appliquer TLS. Ces choix doivent être précisés avant leur mise en œuvre. Les simulations restent plafonnées et sans trafic réseau.

## API JSON locale

Toutes les réponses de succès enveloppent leurs résultats sous `data`. Les erreurs utilisent `error` avec un `code` et un `message`.

### Consulter les événements

`GET /api/events?event_type=simulation_xss&limit=10`

`event_type` est facultatif. `limit` accepte un entier entre 1 et 100 (défaut : 50).

```json
{
  "data": {
    "items": [{
      "id": 12,
      "event_type": "simulation_xss",
      "source": "target_lab",
      "description": "XSS-like test string received as inert text; it was not executed",
      "occurred_at": "2026-12-20 12:00:00",
      "metadata": {"payload": "<script>demo</script>", "executed": false, "simulation": true}
    }],
    "count": 1,
    "limit": 10
  }
}
```

### Consulter et filtrer les alertes

`GET /api/alerts?severity=high&status=new&limit=20`

Filtres `severity` : `low`, `medium`, `high`, `critical`. Filtres `status` : `new`, `in_progress`, `resolved` ; `open` reste lisible pour les données historiques.

```json
{
  "data": {
    "items": [{
      "id": 3,
      "title": "Indicateur XSS dans une entrée",
      "severity": "high",
      "status": "new",
      "created_at": "2026-12-20 12:00:00",
      "rule_id": "XSS_INPUT_INDICATOR",
      "rule_name": "Indicateur XSS dans une entrée",
      "event_type": "simulation_xss|comment_submitted",
      "description": "Indicateurs textuels relevés : script_element. Le contenu reste inerte.",
      "updated_at": "2026-12-20 12:00:00",
      "event_ids": [12]
    }],
    "count": 1,
    "limit": 20
  }
}
```

### Changer le statut et consulter l’historique

`POST /api/alerts/1/status` accepte un objet JSON, par exemple `{"status":"in_progress"}`. La requête doit inclure le cookie de session et l’en-tête `X-CSRF-Token` obtenu dans une page du Target Lab. Les statuts modifiables sont `new`, `in_progress` et `resolved`.

`GET /api/alerts/1/history` retourne l’historique des statuts de l’alerte.

## SQLite

- `target_lab_events` conserve les événements existants et nouveaux.
- `alerts` est étendue de façon additive avec les champs de règle, description, événement et empreinte. Les alertes historiques restent présentes.
- `alert_events` relie les alertes à leurs événements déclencheurs.
- `alert_status_history` conserve les changements de statut.
- `protection_actions` conserve les applications des protections de rendu XSS aux pages locales.
- Les tables initiales `events` et `alerts` ne sont pas supprimées. `events` reste actuellement inutilisée par le collecteur Target Lab.

L’initialisation ajoute uniquement les colonnes et tables manquantes. Elle ne supprime pas les lignes existantes.

## Architecture

```text
cyberguard/
├── api/                 # Routes JSON locales
├── alerts/              # Création, consultation et statut des alertes
├── dashboard/           # Compteurs réels, événements et gestion des alertes
├── detection/           # Règles déterministes et moteur d'analyse
├── logs/                # Validation et collecte centralisée
├── target_lab/          # Pages, simulations et dépôt SQLite des événements
├── protection/          # Traçabilité des protections locales appliquées
├── templates/           # HTML du Dashboard et du Target Lab
└── static/css/          # Styles locaux
tests/                   # Tests du dashboard et du backend
```

Le Dashboard dynamique et la protection XSS sont opérationnels. Le rate limiting DoS et TLS/MITM attendent les paramètres d’application locaux correspondants.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Démonstration reproductible

1. Lancez l'application avec `python -m flask --app run run --debug`, puis ouvrez `http://127.0.0.1:5000/`.
2. Ouvrez le Target Lab à `http://127.0.0.1:5000/lab/`. Les compteurs et journaux consultent la base SQLite configurée.
3. Dans la simulation XSS, soumettez `<script>demo</script>`. Le texte est enregistré comme donnée inerte; la règle `XSS_INPUT_INDICATOR` doit créer une alerte de sévérité haute. L'activité affiche le texte échappé.
4. Lancez la simulation MITM. Un seul événement fictif est ajouté, sans communication interceptée; `MITM_SIMULATION_INDICATOR` doit créer une alerte moyenne.
5. Lancez la simulation DoS avec le nombre proposé (3). Cinq événements au maximum peuvent être enregistrés par soumission; avec le seuil par défaut de 3 en 10 secondes, `DOS_SYNTHETIC_BURST` doit créer une alerte moyenne. Aucun appel HTTP synthétique n'est envoyé.
6. Ouvrez « Activités » pour consulter les événements et « Dashboard » (`/`) pour consulter les compteurs et alertes. Les règles s'exécutent dès la collecte de chaque événement.
7. Dans le Dashboard, consultez l'activité de protection XSS, puis modifiez le statut d'une alerte. Le changement et son historique sont enregistrés dans SQLite.

Les horodatages de cette maquette ont une précision à la seconde. Pour la règle DoS, effectuez la simulation en une seule soumission afin que les événements restent dans la fenêtre de 10 secondes. Les actions de protection affichées tracent l'application de l'encodage de sortie et de la CSP aux pages HTML locales; elles ne signifient pas qu'une attaque a été bloquée. Les scénarios MITM et DoS sont des événements pédagogiques, pas des essais réseau.
