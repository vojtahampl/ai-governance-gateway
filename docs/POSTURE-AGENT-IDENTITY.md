# Deklarovana identita agenta (`X-Agent-Id`) — co se zapisuje a co to kryje

Doplnek k **ADR-0004** v repu agentspm (krok 2 implementovan 27. 10. 2026).

## Tri stavy, ktere musi zustat rozlisitelne

| Hlavicka | Co se stane | Proc |
|---|---|---|
| **chybi** | `agent_id: null` v posture udalosti | Kontrakt to povoluje; spotrebitel to cte jako **neverejne routovani** (EGRESS-001). Neni to chyba. |
| **je, ale URN je neplatne** | **400**, pozadavek se neprovede | Hlavicka je nepovinna. Kdo ji posle, posila ji spravne. Tiche zahozeni by znamenalo, ze volajici mysli, ze je jeho provoz oznaceny, a pritom neni. |
| **je a URN je platne** | zapise se do `agent_declarations`, udalost ho nese | Deklarace, ne identita. |

`attested` je jen tehdy, kdyz je dvojice `client_id x agent_urn`
v `agent_registrations` (viz `scripts/register_agent.py`). Jinak `declared` —
zaznamenane, neduveryhodne. Do podepsaneho seznamu `/posture/agents` se dostanou
**pouze registrovana** URN; deklarace tam nikdy.

## Kde to NENI a proc: auditni kanonikal

`agent_declarations` **nevstupuje do auditniho kanonikalu** (`app/audit/chain.py`).
Byla to volba, ne opomenuti:

* Kanonikal je **pozicni pole** nad pevnym seznamem poli. Pridani pole = nova verze
  retezce.
* `app/audit/service.py` navazuje `prev_hash` jen na zaznamy **teze verze** a
  dokumentuje to jako zamer: segment nove verze zacina od genesis a hranici drzi
  **kotva** (`audit_chain_anchors`).
* Dnes je kotev **nula**. Bump na v3 by tedy (a) poslal 60+ dosud overenych v2
  zaznamu do kategorie „neoveritelne" (`verify_chain` filtruje na aktualni verzi)
  a (b) dal novemu segmentu **nedolozitelny zacatek** (`chain_start_provable: false`).

Za pridani jednoho pole by se tim **zhorsila dolozenost auditu**. Deklaraci proto
kryje **posture retezec**: `record_hash` posture udalosti se pocita nad projekci
VCETNE `agent_id`, takze kdo radek v `agent_declarations` pozdeji prepise, zmeni
hash vsech nasledujicich udalosti a spotrebitel davku odmitne jako rozesly konec
(`detect_tail_truncation` + `verify_event_chain`). Drzi to test
`test_deklarace_meni_hash_udalosti`.

**Je to slabsi garance nez auditni kanonikal** — tamper evidence zije u
spotrebitele (jeho ulozeny `events_tail_hash`), ne v gateway.

## Cena silnejsi varianty (kdyby se rozhodlo pro ni)

1. `CHAIN_VERSION = 3` a `V3_FIELDS = V2_FIELDS + ("agent_id",)`; `canonical_record`
   musi vybirat sadu poli **podle verze zaznamu**, ne podle aktualni konstanty.
2. `verify_chain` musi overovat zaznamy **smisenych verzi** (dnes filtruje
   `hash_version == CHAIN_VERSION` a vse nizsi pocita jako neoveritelne).
3. `checkpoint.py` ma tri dotazy s tymz filtrem — stejna uprava.
4. Rozhodnout hranici: bud **kotva** na posledni v2 hash (pak zustane
   `chain_start_provable`), nebo navazat v3 na v2 hash a tim zmenit pravidlo
   „segment per verze" (to je zmena ADR, ne implementace).
5. Migrace: sloupec `audit_records.agent_id`.

Bod 4 je rozhodnuti, ne prace — proto to tady lezi zapsane misto toho, aby se to
udelalo mlcky.
