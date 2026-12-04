# Faire tourner un nœud en service

> **Pour :** les opérateurs qui veulent un nœud qui démarre avec la machine et redémarre seul.
> Prérequis : un nœud initialisé (`init --root`) ou parrainé (`join`), voir [`install.md`](install.md).

## Linux (systemd)

L'unité fournie, [`packaging/systemd/harpochat-server.service`](../../packaging/systemd/harpochat-server.service),
fait tourner le nœud sous un utilisateur dédié, sans aucun privilège en dehors de l'écoute sur le
port 443. Elle garantit en plus deux propriétés qui découlent de la spec (§7.3, §10) :

- `MemorySwapMax=0` : les boîtes aux lettres, les SURB et les clés Sphinx, qui ne vivent qu'en RAM,
  ne partent **jamais dans le swap** ;
- `LimitCORE=0` : un plantage ne produit **aucun fichier core**, qui contiendrait cette mémoire.

Le reste de l'unité met le nœud en bac à sable : système en lecture seule, pas d'accès aux
répertoires personnels, filtre d'appels système, aucun nouveau privilège.

```bash
sudo useradd --system --home /var/lib/harpochat --shell /usr/sbin/nologin harpochat
sudo install -m 0755 harpochat-server-linux-x86_64 /usr/local/bin/harpochat-server
sudo install -d -o harpochat -g harpochat -m 0700 /var/lib/harpochat

# Nœud parrainé (ou `init --root` pour une racine), en tant qu'utilisateur harpochat :
sudo -u harpochat harpochat-server --dir /var/lib/harpochat join - --endpoint wss://mon-noeud.example:443 < jeton.txt

sudo install -m 0644 harpochat-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now harpochat-server
journalctl -u harpochat-server -f        # démarrage, puis une ligne de compteurs toutes les 10 min
```

Pour arrêter : `sudo systemctl stop harpochat-server`. L'état en mémoire est effacé, et c'est voulu.

### Mise à jour automatique

Chaque fusion dans `main` publie une release signée (voir [`install.md`](install.md)). Le minuteur
[`harpochat-update.timer`](../../packaging/systemd/harpochat-update.timer) cherche une nouvelle
release 5 min après le démarrage, puis toutes les 15 min.
Quand il en trouve une, [`harpochat-update.sh`](../../packaging/systemd/harpochat-update.sh) :

1. vérifie que `SHA256SUMS` a été signé par le workflow Release de ce dépôt (Sigstore, comme
   `scripts/verify-release.sh`), puis l'empreinte du binaire de votre architecture ;
2. installe le binaire, en gardant l'ancien sous `harpochat-server.prev` ;
3. redémarre les nœuds **un par un**, avec 30 s d'écart, pour que le maillage revoie chaque nœud
   avant de couper le suivant ;
4. si un nœud ne tient pas 20 s, remet l'ancien binaire, redémarre ce qui a été redémarré, et
   n'essaie plus cette release. La suivante sera tentée normalement.

La machine ne fait que télécharger : aucun port ouvert, aucun secret, et rien n'est installé sans
signature valide. Une release plus ancienne que celle en place est toujours refusée.

```bash
# cosign vérifie la signature (sur un PC ou un VPS : cosign-linux-amd64).
curl -fsSL -o /tmp/cosign https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-arm64
sudo install -m 0755 /tmp/cosign /usr/local/bin/cosign

base=https://raw.githubusercontent.com/Cronix2/HarpoChat_Serveur/main/packaging/systemd
curl -fsSL -o /tmp/harpochat-update "$base/harpochat-update.sh"
curl -fsSL -o /tmp/harpochat-update.service "$base/harpochat-update.service"
curl -fsSL -o /tmp/harpochat-update.timer "$base/harpochat-update.timer"
sudo install -m 0755 /tmp/harpochat-update /usr/local/sbin/harpochat-update
sudo install -m 0644 /tmp/harpochat-update.service /tmp/harpochat-update.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now harpochat-update.timer
sudo systemctl start harpochat-update     # première vérification tout de suite
journalctl -u harpochat-update -n 20      # « vX.Y.Z en service » ou « vX.Y.Z déjà en place »
```

- Par défaut, il redémarre tous les services `harpochat-*` actifs, donc plusieurs nœuds sur une même
  machine sont pris en charge.
- Pour régler les services, l'écart entre deux nœuds ou le dépôt, créez
  `/etc/default/harpochat-update` avec `SERVICES="harpochat-server harpochat-n2"`, `PAUSE=60` ou
  `REPO=...`.
- `systemctl list-timers harpochat-update` donne la prochaine vérification.
- Pour arrêter les mises à jour automatiques : `sudo systemctl disable --now harpochat-update.timer`.
- Un redémarrage vide la mémoire du nœud, comme toujours. Les autres répliques gardent les boîtes
  aux lettres, d'où le redémarrage un par un.

## Windows (service)

Dans une invite **administrateur**, une seule fois :

```powershell
mkdir C:\ProgramData\HarpoChat
harpochat-server.exe --dir C:\ProgramData\HarpoChat join - --endpoint wss://mon-noeud.example:443 < jeton.txt
# Le service tourne sous le compte LocalService, sans droits d'administrateur : il doit pouvoir lire
# ses deux fichiers, et personne d'autre que les administrateurs ne doit le pouvoir.
icacls C:\ProgramData\HarpoChat /inheritance:r /grant:r "Administrators:(OI)(CI)F" "NT AUTHORITY\LocalService:(OI)(CI)M"
harpochat-server.exe --dir C:\ProgramData\HarpoChat service install
sc.exe start HarpoChat
```

- Le service démarre automatiquement avec Windows. Il s'arrête proprement, mémoire effacée, sur
  `sc.exe stop HarpoChat` et à l'extinction.
- `harpochat-server.exe service uninstall` l'arrête et le supprime.
- En service, le nœud n'a pas de console : ses rares logs sont perdus. Pour diagnostiquer, arrêtez
  le service et lancez `harpochat-server.exe --dir C:\ProgramData\HarpoChat run` dans une console.
- `run --service` ne se lance pas à la main : c'est la commande que le gestionnaire de services
  exécute.

## Résistance à la charge

| Protection | Valeur | Réglage |
|---|---|---|
| Liens simultanés (téléphones et nœuds) | 4 096 | `[limits] max_links` |
| Poignées de main en cours | 256 | fixe |
| Trames par lien téléphone | 50/s, rafales de 200 | fixe |
| Trames par lien nœud | 2 000/s, rafales de 8 000 | fixe |
| Paquets en attente par pair | 1 024 | fixe |
| Mémoire anti-rejeu | ≈ 7 Mo par clé Sphinx, taille fixe | fixe |
| Mémoire des boîtes et des SURB | 512 Mo | `[limits] global_ram_bytes` |

Au-delà d'une limite, le nœud **ferme ou jette sans répondre**, et compte l'événement dans ses
compteurs agrégés. La boucle d'acceptation n'attend jamais.

La clé Sphinx change tous les 7 jours. L'ancienne reste acceptée une semaine de plus, pour que les
paquets en vol et les SURB récents passent, puis elle est effacée : un trafic enregistré ne peut
plus être déroulé avec elle.
