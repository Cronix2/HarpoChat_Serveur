# `harpochat-core` v0.1 — guide d'intégration côté Android

> **Pour :** l'équipe Android.
> **De :** l'équipe serveur. **Date :** 2026-11-26. **Version du noyau :** celle de la release `vX.Y.Z` (page Releases ; une par fusion dans `main`).
> **Contrat de référence :** `docs/SERVER_SPEC.md` v0.2. Les écarts proposés sont dans [`spec-deltas.md`](spec-deltas.md).

## 1. Ce qui change pour vous, en bref

1. **L'ancien protocole JSON est supprimé** côté serveur : `RelayWsTransport`, les trames `hello` /
   `challenge` / `send` / `deliver`, et le format d'enveloppe signé `from`/`to` n'existent plus. Ne
   pas investir dessus.
2. **Tous les formats du mesh viennent d'un seul crate Rust, `harpochat-core`.** Ne réimplémentez ni
   CBOR, ni Sphinx, ni la dérivation des boîtes, ni les jetons en Kotlin : appelez le noyau.
3. **Les bindings Kotlin (uniffi) sont livrés en phase P2** : voir [`gradle-integration.md`](gradle-integration.md).
   Les noms Kotlin suivent ceux de l'API Rust ci-dessous (`build_put` → `buildPut`, etc.).
4. Le noyau est **pur** : aucun réseau, aucun fichier, aucune horloge. L'heure est toujours passée en
   paramètre (`now_unix_secs`). Le réseau (WSS + Noise) reste dans l'app.

## 2. Tailles figées

Valeurs mesurées, aussi présentes dans `crates/harpochat-core/test-vectors/v1.json` (clé `sizes`) :

| | Petit paquet (`Small`) | Grand paquet (`Large`) |
|---|---|---|
| Message Noise sur le fil | 2 048 o | 32 768 o |
| Trame de lien (avant Noise) | 2 032 o | 32 752 o |
| Paquet Sphinx | 2 029 o | 32 749 o |
| Charge utile Sphinx | 1 681 o | 32 401 o |
| **Enveloppe max** (`max_message_len`) | **1 664 o** | **32 384 o** |
| **Blob max dans une PUT** | **1 400 o** | ≈ 32 100 o |
| SURB par SUBSCRIBE | **3** | 16 (plafond `MAX_SURBS`) |

En-tête Sphinx : 348 o. Un SURB sérialisé : 396 o. Chemins de 1 à 5 sauts (`MAX_HOPS = 5`).

**Conséquence importante pour le temps réel (§7.5 de la spec) :** un SUBSCRIBE en petit paquet ne
porte que **3 SURB**, pas ~10. Pour constituer un stock de 10 SURB, l'app envoie **plusieurs
SUBSCRIBE** sur la même boîte (le serveur cumulera les stocks), ou un SUBSCRIBE en grand paquet.

## 3. Modules et usage attendu

### 3.1 Boîtes aux lettres — `mailbox`

- `MailboxKeys::derive(pair_secret: &[u8; 32], epoch: u32)` → clés d'écriture et de lecture de
  l'époque, `mailbox_id()`.
- **Le secret de paire est directionnel :** une boîte A→B et une boîte B→A, chacune avec son propre
  secret. Seul l'expéditeur garde la clé d'écriture, seul le destinataire la clé de lecture.
- Époque = jour UTC : `epoch_of(now)`. **À la reconnexion, relever les 7 époques** renvoyées par
  `epochs_to_poll(now)` (TTL 7 jours).
- PUT : `sign_put(&keys, blob, nonce)` → `WriteAuth`. FETCH / ACK / SUBSCRIBE : construire le
  `Message`, calculer `envelope::read_bound(&msg)`, puis `sign_read(&keys, op, &bound, now, nonce)`.
  Les nonces viennent de `keys::random_bytes::<16>()`. L'horloge du téléphone doit être à ±10 min.

### 3.2 Enveloppes — `envelope`

`Message::{Put, Fetch, Ack, Drop, Loop, Subscribe, FetchResponse, Push, Notify}`, `encode` / `decode`.
Codes de type identiques au §8 de la spec. `DIRECTORY_REQUEST`/`DIRECTORY` n'en font plus partie (écart E1).

### 3.3 Sphinx — `sphinx`

- Envoi : `build_forward(env_bytes, &route, LOCAL_DELIVERY, &delays_ms, class, None)`. La route est
  `gateway → mix(es) → mailbox` (au moins 3 nœuds distincts). `LOCAL_DELIVERY` signifie « remets à
  la boîte aux lettres du dernier nœud ». Les délais (loi exponentielle, moyenne 100 ms) sont tirés
  par l'app.
- Réponses : `create_surb(&[mix…, gateway], inbox_token, surb_id, &delays)` → `(surb, recovery)`.
  Le SURB part dans un FETCH ou un SUBSCRIBE ; **`recovery` reste en RAM dans l'app** (jamais sur
  disque). Quand un paquet revient, la gateway vous le remet avec `surb_id` : retrouvez la
  `SurbRecovery` correspondante et appelez `recover_reply(&recovery, payload)`.
- `inbox_token` : 32 octets aléatoires, enregistrés auprès de la gateway par la trame de lien
  `RegisterInbox` (le format exact de cette trame arrive en P4). Changez-le à chaque connexion.
- SURB « à graine unique » : ni la boîte aux lettres qui répond, ni la gateway ne peuvent lire la
  réponse. Seul l'app peut.

### 3.4 Annuaire et amorçage — `bootstrap`, `directory`, `descriptor`

- Le bloc embarqué dans l'APK est un `Bootstrap { v, roots: [RootEntry { id_pub, endpoints }] }`
  (CBOR, `Bootstrap::decode`). L'obscurcissement reste à votre charge.
- Après réception d'annuaires : `verify_directory(&signed_dir, &bootstrap.root_ids(), now)` pour
  chaque nœud interrogé, puis `intersect(&[vue1, vue2, …])` (§4.2 : un seul nœud ne peut pas vous
  imposer une fausse topologie).
- `Hop::from(&descriptor)` donne un saut de route.

### 3.5 Trames de lien — `link`

`LinkFrame { kind, body }.encode(class)` produit exactement la taille de la classe ; à chiffrer
ensuite avec Noise. `LinkFrame::padding(class)` sert au trafic de couverture de lien.

## 4. Vecteurs de test

`crates/harpochat-core/test-vectors/v1.json` : 14 vecteurs (`inputs` → `output` en hexadécimal) et
la table `sizes`. Les vecteurs Sphinx figent un paquet et les clés des nœuds ; le résultat attendu
est le texte clair après traitement de tous les sauts. Votre CI devra les rejouer via les bindings
de P2. Côté serveur, `cargo test -p harpochat-core --test vectors` les rejoue.

## 6. Connexion à un nœud (phase P4, implémentée côté serveur)

Pile, de bas en haut : **TCP → TLS 1.3 → WebSocket (messages binaires uniquement) → Noise XX**.

1. **TLS :** le nœud présente un certificat auto-signé, régénéré en RAM à chaque démarrage.
   **Acceptez n'importe quel certificat** (mais laissez la vérification des signatures de la
   poignée de main TLS active). TLS ne sert qu'à ressembler à du HTTPS ordinaire. URL de la requête
   WebSocket : `wss://harpochat/` (le chemin est ignoré).
2. **Noise :** `Noise_XX_25519_ChaChaPoly_BLAKE2s`, le téléphone est l'**initiateur**. Utilisez
   `harpochat_core::noise::Handshake::initiator(&X25519Secret::generate(), None)` : une clé statique
   **neuve à chaque connexion**, sans identité. Trois messages binaires : vous écrivez le 1, lisez le
   2, écrivez le 3. Le message 2 porte la preuve `NodeAuth` du nœud. Après `into_transport()`,
   **vérifiez `peer.node_id == Some(id_pub attendu)`**, la clé de la racine ou du descripteur :
   c'est ce qui authentifie le nœud.
3. **Ensuite**, chaque message WebSocket est **un** message Noise de 2 048 o (`Small`) ou de
   32 768 o (`Large`). Le clair est une `LinkFrame` de 2 032 / 32 752 o. Toute autre taille, tout
   message texte ou tout déchiffrement raté **ferme le lien**.
4. **Trames utiles côté téléphone :**

| Trame | Sens | Corps |
|---|---|---|
| `RegisterInbox` (0x04) | téléphone → nœud | 32 octets aléatoires, **nouveaux à chaque connexion**. C'est la destination de vos SURB. |
| `Sphinx` (0x01) | téléphone → nœud | un paquet Sphinx (`sphinx::build_forward` ou `use_surb`). |
| `Deliver` (0x08) | nœud → téléphone | `surb_id[16] ‖ charge utile finale` → `recover_reply(&recovery, payload)`. |
| `DirectoryReq` (0x02) | téléphone → nœud | vide. |
| `Directory` (0x03) | nœud → téléphone | CBOR `Signed<Directory>` → `directory::verify_directory`. |
| `Padding` (0x00) | les deux | trafic de couverture du lien, à ignorer. |
| `CoverRate` (0x09) | téléphone → nœud | `cover_rate_body(hz)` : débit descendant voulu (§8.1). |

5. **Limite de débit :** 50 trames/s par lien, rafales de 200. Au-delà, le lien est fermé.
6. **Rejets silencieux :** une PUT ou un FETCH mal signé, rejoué ou expiré ne reçoit **aucune**
   réponse. Prévoyez un délai d'attente, puis une nouvelle tentative avec un nouveau nonce.
7. **Réponses de FETCH :** une réponse par SURB fourni, au plus ~1 400 o de blobs chacune, avec
   `more = true` s'il reste du courrier. Fournissez plusieurs SURB, ou refaites un FETCH.

**En M1 (P4), le chemin ne compte qu'un saut** : `[gateway]` pour l'aller comme pour les SURB.
Les chemins multi-nœuds arrivent en P5, sans changement de format.

## 7. Chemins multi-nœuds (phase P5, implémentée)

1. **Vue du réseau :** `verifyDirectory` sur les annuaires de plusieurs nœuds, puis
   `intersectDirectories`. Le résultat (`List<FfiNode>`) sert à toutes les fonctions ci-dessous.
2. **Où est une boîte ?** `mailboxNodes(mailboxId, nodes)` renvoie **3 répliques**, choisies par
   hachage de rendez-vous. Expéditeur et destinataire les calculent chacun de leur côté, sans se
   concerter.
   - **PUT** : envoyez une copie à **chaque réplique qui n'est pas votre gateway**.
   - **FETCH / SUBSCRIBE** : interrogez **les répliques qui ne sont pas votre gateway**.

   Une route ne peut jamais finir sur sa propre gateway (`forwardRoute` renvoie `Malformed`) : la
   gateway verrait à la fois votre IP et l'identifiant de la boîte. Avec 3 répliques, l'ensemble de
   l'expéditeur et celui du destinataire ont toujours au moins une réplique en commun.
3. **Aller :** `forwardRoute(nodes, gatewayId, replicaId, 100uL)` renvoie `FfiRoute { hops, delaysMs }`,
   à passer tel quel à `buildForward(env, route.hops, localDelivery(), route.delaysMs, SMALL)`.
4. **Retour (SURB) :** `replyRoute(nodes, gatewayId, replicaId, 100uL)` renvoie `mix… → gateway`, à
   passer à `createSurb(route.hops, inbox, surbId, route.delaysMs)`.
5. **Taille du mesh :** en dessous de 12 nœuds, un mix ; à partir de 12, trois mix (un par couche).
   Les délais suivent une loi exponentielle de moyenne 100 ms, uniquement sur les mix.
   Diversité : le noyau évite deux nœuds du même parrain, puis du même /16 IPv4, et relâche ces
   contraintes dans cet ordre si le mesh est trop petit.
6. **Nœud injoignable :** retirez-le de votre vue et recalculez routes et répliques. Les autres
   répliques gardent le courrier.

## 8. Temps réel et trafic de couverture (phase P6, implémentée)

### 8.1 Ce que la gateway vous envoie : un débit constant

La gateway ne vous envoie plus une trame dès qu'elle en a une. Elle émet à des instants tirés
d'un **processus de Poisson** de débit λ. À chaque instant, elle envoie la prochaine trame réelle
en attente (`Deliver`, `Directory`) ou, à défaut, une trame `Padding`. Un observateur du réseau
voit donc le même flux de trames, que vous receviez du courrier ou non.

- **Ignorez les trames `Padding`**, dans tous vos `recv`.
- **Choisissez λ** avec la trame `CoverRate` : `encodeFrame(COVER_RATE, coverRateBody(hz), SMALL)`.
  Envoyez-la **à chaque connexion**, juste après `RegisterInbox` (le réglage n'est pas mémorisé).
  La gateway borne la valeur à sa configuration (par défaut entre 0,05 et 10 trames/s).
  Une valeur malformée ferme le lien. Sans `CoverRate`, la gateway applique son défaut (1/s).
- **Un nouveau λ s'applique tout de suite** (depuis v0.5.1). Avant cette version, la gateway
  attendait d'abord le créneau tiré à l'ancien débit : en sortant de 0,1/s, 10 s en moyenne et
  parfois une minute.
- **La file descendante est commune à tout ce qui vous revient** : réponses FETCH, PUSH, retours de
  vos loops, `Directory`. À λ = 0,1/s, chaque trame en attente coûte environ 10 s à celles qui la
  suivent, et la gateway ne vide la file d'un coup qu'à partir de 16 trames. Ne baissez λ qu'une
  fois les réponses attendues arrivées.
- **Compromis à régler côté app** (spec §6.3). Une trame fait 2 Ko et une trame réelle attend en
  moyenne 1/λ :

| λ | Données descendantes | Latence ajoutée (moyenne) | Usage conseillé |
|---|---|---|---|
| 2 /s | ≈ 15 Mo/h | 0,5 s | conversation ouverte |
| 1 /s | ≈ 7 Mo/h | 1 s | app au premier plan |
| 0,5 /s | ≈ 3,6 Mo/h | 2 s | app verrouillée (choix de l'app depuis le 2026-12-06, en envoi comme en réception) |
| 0,1 /s | ≈ 0,7 Mo/h | 10 s | arrière-plan, débit le plus économe |
| 0,05 /s | ≈ 0,35 Mo/h | 20 s | économie maximale |

### 8.2 Ce que vous envoyez : votre propre couverture (spec §6.3)

Le serveur ne peut pas masquer votre trafic montant : c'est à l'app de le faire.

1. Émettez un paquet Sphinx à chaque instant d'un processus de Poisson de débit λ_up (spec §13 :
   environ 1 toutes les 2 s app ouverte, moins en arrière-plan) : intervalle `-ln(1-u)/λ_up`.
2. À chaque instant : si un vrai paquet attend (PUT, FETCH, ACK, SUBSCRIBE), envoyez-le, sinon un
   leurre, moitié *drop*, moitié *loop* :
   - **Drop** : `buildDrop()` le long de `forwardRoute(nodes, gw, replique, 100)` vers une réplique
     prise au hasard (pas votre gateway). La mailbox le jette.
   - **Loop** : `phoneLoopRoute(nodes, gw, 100)` puis
     `buildLoopPacket(route.hops, inbox, loopId, route.delaysMs)`, avec `loopId` = 16 octets
     aléatoires. Il revient en trame `Deliver` dont les 16 premiers octets valent `loopId`.
   - **App verrouillée : uniquement des drops.** Tout ce qui descend vers le téléphone partage la
     file FIFO du lien descendant (§8.1). À 0,1/s, des retours de loops suffisent à la remplir :
     un PUSH attendait alors 20 à 30 s derrière eux (latence moyenne 1/(λ − flux descendant)).
     Sans loops, le PUSH ne fait la queue que derrière les autres PUSH : mesuré à 1 à 2 s le plus
     souvent, 10 s au pire. Les loops reprennent à l'ouverture de l'app. Le flux observable ne
     change pas : la gateway envoie du padding à la place des retours. Cela reste vrai à 0,5/s :
     avec moitié de loops, leurs retours (0,25/s) occuperaient la moitié du lien descendant, et un
     PUSH attendrait environ 4 s au lieu de 2 s en moyenne.
3. **Pertes :** un loop non revenu après Σ`delaysMs` + 10 s est perdu. Comptez-le contre chaque
   nœud de sa route (hors gateway). Un nœud qui perd plus de 75 % de vos loops, sur au moins
   10 essais, est évité dans vos routes. Les nœuds font la même chose de leur côté. Ne publiez
   rien : ces mesures restent dans l'app.
4. Ne faites jamais partir un vrai paquet « tout de suite » en dehors du rythme : c'est ce rythme
   qui rend vos envois indiscernables.

### 8.3 Recevoir en temps réel : SUBSCRIBE → PUSH / NOTIFY (spec §7.5)

1. **À chaque connexion** (votre `inbox` change, donc les anciens SURB ne mènent plus nulle part),
   et pour chaque `mailbox_id` surveillé (époque courante, et la précédente pendant le
   recouvrement), envoyez un `SUBSCRIBE` à **chaque réplique qui n'est pas votre gateway** :
   `buildSubscribe(keys, surbs, until, now)`, avec 3 SURB par paquet `Small`
   (`sizes(SMALL).maxSurbsPerSubscribe`). Chaque SURB est créé avec
   `replyRoute(nodes, gw, replique, 100)`.
2. **Le serveur garde au plus 32 SURB par boîte** (et 100 000 par nœud). `until` est ramené à
   24 h au plus. Un `until <= now` **désabonne**. Les rejets sont silencieux. Quand le stock d'une
   boîte est plein, chaque nouveau SURB **évince le plus ancien** (écart E23).
3. **À chaque PUT accepté**, la réplique consomme **un** SURB, **le plus récent** (E23), et vous
   envoie :
   - `Push { mailboxId, blobs: [{ id, blob }] }` si le blob tient dans une réponse `Small` ;
   - sinon `Notify { mailboxId, pending }` : faites un `FETCH`.
4. **Réapprovisionnez** : après chaque push reçu, renvoyez un `SUBSCRIBE`. Il passe dans votre
   rythme de couverture (§8.2).
5. **Doublons :** chaque réplique pousse sa copie, avec **son propre** `id`. Dédupliquez sur le
   contenu (le message chiffré de bout en bout), puis envoyez un `ACK` à **chaque** réplique avec
   l'`id` qu'elle vous a donné. Le blob reste stocké jusqu'à l'ACK : un push perdu ne coûte que
   de la latence.
6. **Repli :** si aucun push n'arrive (stock épuisé, nœud redémarré), le `FETCH` périodique
   (§7) prend le relais.

Latence mesurée en test (5 nœuds, liens à 50 /s, téléphone à 20 /s) : **moins de 2 s** entre
la PUT et le PUSH. Avec λ = 1 /s, comptez environ 1 s de plus.

### 8.4 Boîte partagée par plusieurs clients : jetons d'abonné et relève incrémentale

Pour les groupes : une boîte dont plusieurs clients ont la clé. Pour le serveur, ce n'est qu'une
boîte ; il ne sait rien des groupes ni de leurs membres.

1. **Un PUSH par abonné (écart E25).** Abonnez-vous avec
   `buildSubscribeWithToken(keys, token, surbs, until, now)`, où `token` fait 16 octets
   aléatoires, **stables par membre et par boîte** : tirez-le une fois et gardez-le pour la
   génération.
   - La réplique garde une réserve par jeton, de **4 SURB** au plus. Les plus récents sont gardés.
   - Chaque PUT accepté consomme le SURB le plus récent **de chaque jeton** : tous les abonnés sont
     poussés, l'auteur du message compris s'il est abonné.
   - **32 jetons** au plus par boîte. Au-delà, un nouveau jeton est ignoré, sans réponse.
   - `until <= now` avec un jeton ne retire que la réserve de ce jeton.
   - Sans jeton, `buildSubscribe` garde la réserve anonyme unique de 32 SURB (§8.3) : rien ne change
     pour les boîtes à deux. Une boîte peut avoir les deux sortes à la fois.
   - Ce que la réplique apprend : le nombre de jetons d'une boîte, jamais qui les détient.
2. **Relève incrémentale (écart E26).**
   `buildFetchAfter(keys, max, afterBlobId, surbs, now)` ne renvoie que les blobs arrivés **après**
   `afterBlobId` (l'`id` de 16 octets d'un blob déjà reçu de **cette** réplique), du plus ancien
   au plus récent.
   - Si la réplique ne détient plus ce blob (expiré ou acquitté), elle renvoie **tout** depuis le
     plus ancien.
   - Chaque réplique a ses propres `id` : gardez le dernier `id` vu **par réplique**.
3. **Ne jamais acquitter dans une boîte partagée.** Un ACK de n'importe quel membre supprime le
   blob pour tous. Laissez la durée de vie (7 jours) faire, et dédupliquez côté app.
4. **Quotas** : par `mailbox_id`, donc par boîte et par jour UTC. C'est 1 000 blobs ou 50 Mo, sans
   éviction : une fois plein, les PUT suivants sont refusés sans réponse jusqu'au jour suivant.
5. **Signature** : le jeton et `afterBlobId` sont couverts par la signature de lecture. Les SURB
   doivent avoir la taille normale (`create_surb`) : une FETCH avec un SURB d'une autre taille est
   ignorée.

## 9. Chiffrement de bout en bout : Olm (vodozemac)

Votre demande du design N2 (2026-11-28) est faite telle quelle. Les objets `OlmAccount` et
`OlmSession` exposent vodozemac 0.11 (Apache-2.0), en Olm v1, compatible libolm. Le code est
pur, sans E/S. Le serveur n'en voit rien : un message Olm est le contenu d'un blob.

```kotlin
// Une fois par appareil, puis stockez le pickle (chiffré par la clé de 32 o que vous fournissez).
val account = OlmAccount()                       // ou OlmAccount.fromPickle(bytes, key)
account.generateOneTimeKeys(1u)                  // 1 à 50 clés par appel
val myIdentity = account.identityKey()           // 32 o, dans la demande / l'acceptation d'appairage
val myOtk = account.oneTimeKeys().first()        // 32 o, idem
account.markKeysAsPublished()

// A (qui a reçu identityKey + oneTimeKey de B) ouvre la session :
val s = account.createOutboundSession(theirIdentity, theirOtk)
val m = s.encrypt(plaintext)                     // OlmEncrypted(msgType, body)

// B, à la réception du premier message (msgType == 0) :
val inbound = account.createInboundSession(theirIdentity, m.body)   // .session, .plaintext
// → re-pickler le compte : la clé à usage unique a été consommée.

// Ensuite, des deux côtés :
session.decrypt(msgType, body)                   // désordre accepté ; rejeu et falsification refusés
session.pickle(key)                              // après chaque encrypt/decrypt
```

- **Tailles mesurées** : avec un texte de 1 000 o, le message pré-clé fait 1 162 o et le message
  normal 1 056 o (test `a_1000_byte_text_fits_a_blob`). Le surcoût est de 154 o pour le
  pré-clé et 48 o pour le normal, plus le bourrage AES-CBC à 16 o. Dans un blob de 1 400 o, le
  texte peut donc aller jusqu'à environ 1 230 o.
- **Pré-clé tant que l'autre n'a pas répondu** : les messages de A restent de type 0 jusqu'à ce
  qu'il ait déchiffré une réponse de B. Côté réception, essayez d'abord `decrypt` sur la session
  existante ; s'il échoue et que `msgType == 0`, faites `createInboundSession`.
- **Erreurs** : `BadSignature` pour un message falsifié ou rejoué, une mauvaise clé de pickle, ou
  une identité d'expéditeur qui ne correspond pas. `Malformed` pour des octets illisibles.
  `InvalidArgument` pour une clé qui ne fait pas 32 o.
- **Poids** : environ 350 Ko par ABI dans `libcorekit.so`.

## 10. Chiffrement de groupe : Megolm (vodozemac)

Votre demande du design des groupes (2026-11-29) est faite. `GroupSession` et
`InboundGroupSession` exposent Megolm v1 de vodozemac 0.11 (compatible libolm : AES-256-CBC,
HMAC-SHA-256 tronqué à 8 o, signature Ed25519 de la session). Le code est pur, sans E/S. Le serveur
n'en voit rien.

```kotlin
// Chaque membre a sa session d'envoi, et la pickle après chaque encrypt.
val out = GroupSession()                          // ou GroupSession.fromPickle(bytes, key)
val key = out.sessionKey()                        // à envoyer aux autres membres, par Olm
val msg = out.encrypt(plaintext)                  // ByteArray ; l'index avance
out.messageIndex(); out.sessionId()               // index du prochain message ; identifiant

// Chaque membre garde une copie de réception par autre membre :
val inb = InboundGroupSession(keyReçue)           // signature de la clé vérifiée
val d = inb.decrypt(msg)                          // GroupDecrypted(plaintext, messageIndex)
inb.sessionId(); inb.firstKnownIndex()
inb.pickle(key) / InboundGroupSession.fromPickle(bytes, key)

megolmMaxMessageLen(n)                            // taille au pire d'un message pour n o de clair
```

- **Taille** : `megolmMaxMessageLen(n)` = 82 + n arrondi aux 16 octets suivants (bourrage AES-CBC,
  au moins 1 octet). Cela couvre la version, l'index (jusqu'à 6 o), le chiffré, le MAC (8 o) et la
  signature (64 o). Exemple mesuré : 1 100 o de clair donnent au plus 1 186 o.
- **Rejeu : à vous de le refuser.** Megolm déchiffre de nouveau un message déjà vu, avec le même
  `messageIndex`. Refusez tout couple `(sessionId, messageIndex)` déjà traité. Le désordre est
  accepté.
- **Clé reçue tard** : une copie créée depuis `sessionKey()` ne lit que les messages à partir de
  l'index courant de l'expéditeur (`firstKnownIndex`). Les plus anciens donnent `Expired`.
- **Erreurs** :
  - `BadSignature` : message falsifié ou d'une autre session, clé de session dont la signature est
    fausse, ou mauvaise clé de pickle ;
  - `Expired` : index antérieur à `firstKnownIndex` ;
  - `Malformed` : octets illisibles ;
  - `InvalidArgument` : clé de pickle qui ne fait pas 32 o.
- **Signature de la liste des membres** : rien dans le noyau. Comme convenu, l'app signe avec sa
  propre clé Ed25519 par groupe.

## 11. Pièces jointes : morceaux LARGE dans une boîte éphémère

Décision du porteur du projet (2026-12-04), option (b) : la fuite de volume est assumée, mais
atténuée. Un observateur voit qu'un téléphone envoie ou reçoit des paquets `Large`, et le
**palier** du média. Il ne voit ni la taille exacte, ni le destinataire, ni le contenu.

### 11.1 Format (noyau)

```kotlin
val bucket = attachmentBucketFor(bytes.size.toULong())  // K256, M1, M4, ou null au-delà de 4 Mio
val sealed = attachmentSeal(bytes, bucket!!)            // SealedAttachment(key, chunks)
attachmentChunkCount(len, bucket)                       // 9, 33 ou 132 ; TooLarge si len dépasse
attachmentChunkIndex(chunk)                             // index lu dans l'en-tête, sans clé ;
                                                        // morceau entier ou ses 4 premiers octets (E28)
attachmentOpen(key, chunks)                             // ordre quelconque ; tous les morceaux
attachmentSizes()                                       // tailles ci-dessous
```

| | Valeur |
|---|---|
| Paliers (`attachmentBucketCapacity`) | 256 Kio (262 144 o), 1 Mio, 4 Mio. C'est aussi le plafond |
| Morceaux par palier | **9**, **33**, **132** : toujours le même nombre, quelle que soit la taille réelle |
| Clair par morceau (`chunkPlaintext`) | 32 000 o |
| En-tête de chaque morceau (`chunkHeader`) | 4 o : version, palier, index (u16 BE). C'est le `headLen` d'une vérification (§11.2) |
| Taille de chaque morceau (`chunkBlob`) | **32 020 o** : en-tête de 4 o (version, palier, index), chiffré, étiquette GCM de 16 o |
| Blob max d'une PUT `Large` (`largePutBlobMax`) | 32 120 o (1 400 o en `Small`) |

- Le média est bourré au palier : longueur sur 4 o, données, puis des zéros. Chaque morceau est
  chiffré en AES-256-GCM avec une **clé neuve par média**. Le nonce vaut l'index du morceau ; les
  données associées lient le palier, l'index et le nombre total de morceaux.
- `attachmentOpen` refuse :
  - un morceau manquant, en double ou d'un autre palier : `Malformed` ;
  - un morceau modifié ou déplacé, ou une mauvaise clé : `BadSignature`.
- Vecteurs de test : `test-vectors/attachment-v1.json`, dans l'archive. Il contient l'empreinte
  SHA-256 de chaque morceau, et deux morceaux complets pour le cas de 1 000 o.

### 11.2 Transport

1. **Boîte éphémère** : `FfiMailboxKeys.derive(secret, epoch)`, avec `secret` = 32 o aléatoires
   par pièce jointe et `epoch` = époque du dépôt. Le message E2EE porte `secret`, `epoch`, la clé
   du média, le palier, et le type et le nom si besoin. Pour un groupe : un seul dépôt.
2. **Envoi** : une `buildPut(keys, chunk)` par morceau et par réplique, construite avec
   `buildForward(..., FfiSizeClass.LARGE)` et envoyée dans une trame `Large`
   (`encodeFrame(SPHINX, pkt, LARGE)`).
   - La gateway et les nœuds acceptent les paquets `Large` mêlés au flux `Small`. Il n'y a **aucun
     réglage** à faire côté gateway pour votre flux `Large` séparé : le débit montant est entièrement
     à vous.
   - La limite d'une gateway porte sur le nombre de trames, pas sur leur taille : 50 trames/s en
     moyenne, 200 en rafale.
3. **Réception (E27)** : `buildFetch` ou `buildFetchAfter` avec jusqu'à 16 SURB, dans un paquet
   `Large` dès qu'il y a plus de 3 SURB (`sizes(LARGE).maxSurbsPerSubscribe` donne la limite).
   - Chaque blob trop grand pour une réponse `Small` revient **seul** dans une réponse `Large`, une
     par SURB. Les petits blobs restent groupés en `Small`.
   - Les SURB n'ont pas de classe : rien ne change dans `createSurb`.
   - `more = true` : relancez avec `buildFetchAfter` à partir du dernier `id` reçu de **cette**
     réplique.
4. **Débit de réception** : la gateway vous envoie chaque morceau dans un créneau de votre
   `CoverRate`. Pour télécharger 132 morceaux vite, montez `CoverRate` (jusqu'à 10/s) pendant le
   téléchargement, puis revenez au réglage normal.
5. **Pas d'ACK, pas de PUSH** : les morceaux expirent avec la durée de vie du nœud (7 jours).
   Plusieurs destinataires peuvent les relire.
6. **Quotas** :
   - 1 000 blobs ou 50 Mo par boîte et par jour, donc largement de quoi loger un média de 4 Mio ;
   - la RAM d'un nœud est bornée (128 Mio sur harpo2 et harpo3) : un PUT refusé ne reçoit aucune
     réponse. Vérifiez que tous les morceaux sont bien là (étape 7) avant d'envoyer le message qui
     porte la clé.
7. **Vérification par en-têtes (E28)** : sans retélécharger les morceaux.

   ```kotlin
   val fetch = buildFetchHead(keys, attachmentSizes().chunkHeader.toUByte(), 1000u,
                              afterBlobId = null, surbs, now)   // 1 à 3 SURB, paquet Small
   // Réponse : un FetchResponse ordinaire ; chaque blob = les 4 premiers octets d'un morceau.
   val held = blobs.map { attachmentChunkIndex(it.blob) }.toSet()
   val missing = (0 until chunkCount).filter { it.toUInt() !in held }   // à renvoyer
   ```

   - La réplique met jusqu'à 64 en-têtes par réponse : `Small` s'ils y tiennent, sinon `Large`.
     Un média M4 (132 morceaux) tient donc en 3 réponses, et 3 SURB suffisent, dans un paquet `Small`.
   - `more = true` : relancez avec `afterBlobId` = l'`id` du dernier en-tête reçu sur le SURB de
     plus haut rang, comme pour une relève normale.
   - `headLen` va de 1 à 64 (`InvalidArgument` sinon). Le champ est couvert par la signature de
     lecture : un nœud ne peut pas transformer une vérification en relève complète, ni l'inverse.
   - **Nœud antérieur à v0.5.0** : il ne connaît pas le champ, refuse la requête et **ne répond
     pas**. Prévoyez un délai, puis repliez-vous sur la vérification par `buildFetch`.
8. **Débit d'envoi d'un M4** : 5 morceaux/s au plus. Chaque lien entre nœuds envoie 10 trames/s,
   partagées par tout le trafic : à 10/s, un envoi de 132 morceaux par réplique ferait attendre les
   messages des autres utilisateurs derrière lui.

## 12. Chiffrement de l'app dans le noyau (v0.6.0)

Décision du porteur du projet (2026-12-06) : le chiffrement que l'app faisait encore en Kotlin
(`Crypto.kt`, BouncyCastle) passe dans le noyau, sous forme d'opérations de haut niveau. Les formats
sont **identiques octet pour octet** à ceux de l'app avant v0.6.0 : les contacts et les groupes
existants continuent de fonctionner. Les nœuds ne voient rien de ces formats, qui sont à l'intérieur
des blobs.

- **Restent dans l'app** : le coffre (PBKDF2, Keystore) et le code de sécurité (SHA-512 itéré).
- **Preuve d'équivalence** : les vecteurs de l'équipe Android, `crypto-vectors.json` (toute l'aléa
  fixé), sont repris tels quels dans `crates/harpochat-core/tests/data/app-crypto-vectors.json`.
  Chaque blob s'ouvre, et le rescellement avec le même nonce redonne les mêmes octets, via le noyau
  comme via les fonctions exportées.
- **`testNonce`** : toutes les fonctions qui scellent le prennent en dernier paramètre. Passez
  toujours `null` dans l'app : le noyau tire alors un nonce aléatoire. Une valeur de 12 o ne sert
  qu'à rejouer des vecteurs : réutiliser un nonce sous la même clé casse AES-GCM.
- **Tailles** : tout blob scellé fait 256, 512, 1 024 ou 1 400 o. Le clair bourré tient au plus en
  1 370 o, soit 1 369 o de corps pour une enveloppe de contact ou un contenu de groupe (`TooLarge`
  au-delà).
- **Erreurs** :
  - `BadSignature` : mauvaise clé, blob altéré, ou blob d'un autre format (chaque format a ses propres
    données associées) ;
  - `Malformed` : contenu trop court, longueur annoncée qui dépasse, sorte de groupe 0, ou clé
    éphémère d'ordre faible à l'appairage ;
  - `UnsupportedVersion` : octet de version différent de 2 dans une demande ou une acceptation ;
  - `InvalidArgument` : une clé, un identifiant ou un nonce qui n'a pas la bonne longueur.

### 12.1 Appairage (spec §9)

```kotlin
val inv = pairingInviteKeys(s)                     // inviteId (hex), requestBox, requestKey
// B
val eph = x25519Keypair()                          // privateKey à garder jusqu'à la fin, puis effacer
val req = PairingRequest(eph.publicKey, kB, idOlmB, otkB, nomB)
val reqBlob = pairingRequestSeal(s, req, null)     // à déposer dans requestBox
// A
val r = pairingRequestOpen(s, reqBlob)
val resp = pairingResponseKeys(s, r.kB)            // responseBox, responseKey
val accBlob = pairingAcceptSeal(s, r.kB, PairingAccept(ephA.publicKey, idOlmA, preKeyMsg, nomA), null)
// B
val acc = pairingAcceptOpen(s, kB, accBlob)
// Les deux
pairingSas(s, req)                                 // "976 786"
val sec = pairingSecrets(s, monEphPrive, sonEphPublic, inviter = estA, idOlmA, idOlmB)
// sec.root, a2bBox, b2aBox, a2bKey, b2aKey, threadId (hex). A envoie par a2b, B par b2a.
```

- Les noms sont coupés à 64 octets UTF-8 sans casser un caractère, au scellement. À l'ouverture, un
  UTF-8 invalide est remplacé par `�`, comme le faisait Kotlin.
- `pairingSecrets` refuse un secret X25519 nul (`Malformed`).

### 12.2 Enveloppes d'un contact

```kotlin
val blob = contactEnvelopeSeal(sec.a2bKey, olmType, olmBody, null)
val (olmType, body) = contactEnvelopeOpen(sec.a2bKey, blob)   // ContactOpened
```

Format : `seal(clé de sens, pad(type Olm ‖ corps), "calc-msg-v2")`. Un clair débourré de moins de
2 o est refusé.

### 12.3 Groupes

```kotlin
val k = groupKeys(secret, gid)                         // groupBox, envelopeKey ; gid = 16 o
groupSubscriberToken(signingSeed, k.groupBox)          // 16 o
val blob = groupEnvelopeSeal(k.envelopeKey, kind, content, null)   // kind 1..255, numéroté par l'app
val (kind, content) = groupEnvelopeOpen(k.envelopeKey, blob)        // GroupOpened

groupSigningPublic(seed)                               // clé publique Ed25519 d'un membre
groupContentRank(content)                              // 1er octet : rang de l'expéditeur
groupSessionContent(seed, gid, gen, rank, megolmKey) / groupSessionVerify(content, gid, gen, signer)
groupRecogCode(cléDeSens, gid)                         // 8 o
groupRecogContent(seed, gid, gen, rank, codes)         // ≤ 64 codes, complétés d'aléa et mélangés
groupRecogVerify(content, gid, gen, signer)            // GroupRecog(rank, 64 codes)
groupLeaveContent(seed, gid, gen, rank) / groupLeaveVerify(...)          // rang qui part
groupTransferContent(seed, gid, gen, from, to) / groupTransferVerify(...) // GroupTransfer(from, to)
```

- Vérifiez toujours avec la clé du rang lu par `groupContentRank`. Une signature est liée au groupe,
  à la génération et au rang : changer l'un d'eux donne `BadSignature`.
- Les signatures sont Ed25519 pur (RFC 8032), déterministes. La vérification est stricte : clés
  d'ordre faible et signatures non canoniques refusées.
- MSG (`rang ‖ message Megolm`) n'a pas de signature propre : il n'y a rien à appeler dans le noyau.
- `groupRecogCode` prend la même clé de sens que l'app avant v0.6.0 (dans les vecteurs : `a2bKey`).

### 12.4 Hachages et bourrage

`sha256(data)`, `hmacSha256(key, data)` (noms de groupe, empreinte des blobs pour l'ACK),
`padMessage(data)` / `unpadMessage(padded)` si vous en avez encore besoin hors des formats ci-dessus.
Il n'y a pas de signature Ed25519 générique : dites-le si un usage hors groupes en a besoin.

## 5. Ce qui arrive ensuite

| Phase | Pour vous |
|---|---|
| P2 | **Fait** : voir [`gradle-integration.md`](gradle-integration.md). |
| P4 | **Fait** : voir §6. Premier serveur joignable (`harpochat-server run`). |
| P5 | **Fait** : voir §7. |
| P6 | **Fait** : voir §8. Trames `Padding` à ignorer, `CoverRate`, SUBSCRIBE / PUSH, loops. |
| P7 | **Fait**, rien à changer côté app : les annuaires listent aussi les nœuds parrainés, avec leur chaîne de `Vouch`. `verifyDirectory` vérifie les chaînes jusqu'aux racines embarquées, les révocations et la limite de 3 parrainages par 30 jours. Le champ `sponsor` de `FfiNode` sert déjà à la diversité des chemins. |
| P8 | **Fait**. Un point à respecter : la **clé Sphinx de chaque nœud change tous les 7 jours** (l'ancienne reste acceptée 7 jours de plus) et un descripteur expire après 24 h. Rafraîchissez l'annuaire au moins une fois par jour, et à chaque reconnexion, avant de construire routes et SURB. Un paquet construit pour une clé vieille de plus de deux semaines est jeté sans réponse. |
| N2 (Olm) | **Fait** : voir §9. `OlmAccount` / `OlmSession` (vodozemac), à la place de `PairCipher`. |
| Pièces jointes | **Fait** : `attachmentSeal` / `attachmentOpen` et réponses FETCH en `Large` (§11, E27). |
| Groupes | **Fait** : boîte partagée, avec `buildSubscribeWithToken` et `buildFetchAfter` (§8.4, E25, E26), et Megolm avec `GroupSession` / `InboundGroupSession` (§10). |
| Chiffrement de l'app | **Fait (v0.6.0)** : appairage, enveloppes de contact et de groupe, bourrage, SHA-256 et HMAC dans le noyau (§12). BouncyCastle peut quitter l'app. |
