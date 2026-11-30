"""Only use an empty, disposable PostgreSQL database named stools_alias_fixture."""
import contextlib
import io
import itertools
import os
from decimal import Decimal
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import stools_ad_users as ad


POOL = [ad.Account("Sergey", "Ivanov", "SIvanov", "SIvanov@somemail.com"),
        ad.Account("Anna", "Petrova", "APetrova", "APetrova@somemail.com")]
NORTH = r"OU=Team\, East,OU=Office,DC=north,DC=test"
SOUTH = r"OU=Team\, East,OU=Office,DC=south,DC=test"
ALICE = "CN=First Person," + NORTH
BOB = "CN=Second Person," + SOUTH


class Rules(unittest.TestCase):
    def test_overflow_and_dn(self):
        accounts = list(itertools.islice(itertools.chain(POOL, ad.extra_accounts(POOL)), 4006))
        self.assertEqual(len({a.login.casefold() for a in accounts}), 4006)
        self.assertEqual(len({a.cn for a in accounts}), 4006)
        self.assertTrue(all(len(a.login) <= 20 and a.upn.endswith("@maindomain.ru") for a in accounts))
        d = ad.Directory()
        p = d.identity({"sam": "one", "dn": ALICE}, create=True)
        d.assign(POOL)
        dn = d.dn(ALICE, p)
        self.assertEqual(d.dn(ALICE.replace(r"\,", r"\2C"), p), dn)
        self.assertEqual(dn.split(",", 1)[1], d.dn(NORTH))
        self.assertNotEqual(d.dn(NORTH), d.dn(SOUTH))
        self.assertEqual(d.dn(dn), dn)
        self.assertEqual(d.text(r"C:\Users\one\AppData\Local"), r"C:\Users\SIvanov\AppData\Local")
        self.assertEqual(d.dn(ALICE, False).split(",")[0], "CN=First Person")

    def test_ldap_attributes_and_ambiguous_short_login(self):
        d = ad.Directory()
        first = d.identity({"sam":"wave","domain":"north.test","sid":"S-1-5-21-7-1"}, create=True)
        second = d.identity({"sam":"wave","domain":"south.test","sid":"S-1-5-21-7-2"}, create=True)
        d.ids = {1:first, 2:second}
        d.group_sids.add("s-1-5-21-7-3")
        tree = {"dn":ALICE, "attributes":{"objectClass":["user"],"sAMAccountName":["wave"],"givenName":["Old"]}}
        group = {"owner":{"sid":"S-1-5-21-7-3","sam":"wave","domain":"north.test"}}
        ad.visit(d,tree)
        ad.visit(d,group)
        d.assign(POOL)
        self.assertEqual(len(d.people), 2)
        target = ad.visit(d, tree)
        self.assertEqual(target["attributes"]["sAMAccountName"], ["SIvanov"])
        self.assertEqual(target["attributes"]["mail"], POOL[0].email)
        self.assertNotIn("mail", target)
        self.assertTrue(target["dn"].startswith("CN=Sergey Ivanov,"))
        self.assertEqual(ad.visit(d, group)["owner"]["sam"], "wave")
        with self.assertRaises(ad.Problem):
            ad.visit(d, "wave", "username")

    def test_unlinked_vm_local_group_member_with_reused_name(self):
        d = ad.Directory()
        for i, realm in enumerate(("north.test", "south.test"), 1):
            d.ids[i] = d.identity({"sam":"wave","domain":realm,"sid":"S-1-5-21-9-%d" % i}, create=True)
        row = {"source":"vm", "member_kind":"user", "member_name":"wave", "user_id":None,
               "member_domain":"", "member_sid":""}
        self.assertIsNone(ad.source_person(d, "asset_group_member", row))
        self.assertEqual(len(d.people), 2)
        d.assign(POOL)
        cols = {name:("text","") for name in row}
        self.assertEqual(ad.transform_row(d, "asset_group_member", row, cols), {})
        linked = dict(row, user_id=1)
        self.assertEqual(ad.transform_row(d, "asset_group_member", linked, cols)["member_name"], POOL[0].login)
        self.assertIs(ad.source_person(d, "asset_group_member", dict(row, member_domain="south.test")), d.ids[2])

    def test_host_observations_keep_their_identity_across_dns_zones(self):
        d = ad.Directory()
        d.add_domain("north.test", "NORTH")
        d.add_domain("south.test", "SOUTH")
        d.identity({"sam":"server","domain":"north.test","dn":ALICE}, create=True)
        d.assign(POOL)
        for realm in ("north.test", "south.test"):
            fqdn = "server." + realm
            row = {"source":"dns", "source_key":fqdn, "name":"server", "fqdn":fqdn, "domain":realm,
                   "extra":{"hostname":"server", "manager": ALICE}}
            cols = {k:("text","") for k in row}
            cols["extra"] = ("jsonb","")
            patch = ad.transform_row(d, "asset_observation", row, cols)
            self.assertEqual(set(patch), {"extra"})
            self.assertEqual(patch["extra"]["hostname"], "server")
            self.assertEqual(patch["extra"]["manager"], d.dn(ALICE))
            self.assertEqual(d.text(fqdn), fqdn)
        self.assertEqual(d.text(r"NORTH\server"), "CORP\\" + POOL[0].login)

    def test_finding_codes_are_not_user_references(self):
        d = ad.Directory()
        d.identity({"sam": "account", "domain": "north.test"}, create=True)
        d.assign(POOL)
        row = {"shape": "account", "object_type": "account", "field": "account",
               "value": r"NORTH\account", "kind": 3}
        cols = {k:("text","") for k in row}
        patch = ad.transform_row(d, "finding", row, cols)
        self.assertEqual(patch, {"value": "CORP\\" + POOL[0].login})
        self.assertEqual(ad.transform_row(d, "vm_ref_state", {"name":"account"}, {"name":("varchar","")}), {})

    def test_public_terms_and_explicit_directory_references(self):
        d = ad.Directory()
        d.add_domain("north.test", "NORTH")
        d.identity({"sam":"account","domain":"north.test","display_name":"Former Person","upn":"acct@north.test"}, create=True)
        d.assign(POOL)
        row = {"description": r"An account can open /home/account and NORTH\account for Former Person.",
               "evidence_json": '{"product":"account","users":[{"sam":"account","domain":"north.test"}]}',
               "raw_json": '{"product":"account"}'}
        cols = {k:("text","") for k in row}
        out = ad.transform_row(d, "vm_ksc_cve", row, cols)
        self.assertEqual(out["description"], r"An account can open /home/SIvanov and CORP\SIvanov for Sergey Ivanov.")
        self.assertEqual(ad.unpack(out["evidence_json"])["users"][0]["sam"], "SIvanov")
        self.assertEqual(ad.unpack(out["evidence_json"])["product"], "account")
        self.assertNotIn("raw_json", out)
        intel = {"title": "An account is required", "body": r"Profile NORTH\account was mentioned."}
        patch = ad.transform_row(d, "th_intel_item", intel, {k:("varchar","") for k in intel})
        self.assertNotIn("title", patch)
        self.assertIn(POOL[0].login, patch["body"])
        url = "https://public.example/article?dc=99&story=1"
        self.assertEqual(d.text(url, "title"), url)
        self.assertTrue(d.text(ALICE, "title").endswith(ad.BASE_DN))

    def test_precise_json(self):
        val = '{"x":1.12345678901234567890123456789}'
        self.assertEqual(ad.pack(ad.unpack(val)), val)
        with self.assertRaises(ad.Problem):
            ad.unpack('{"dup":0,"dup":1}')


@unittest.skipUnless(os.environ.get("STOOLS_AD_USERS_TEST_DSN"), "set DSN of disposable test db")
class PostgreSQLFlow(unittest.TestCase):
    def setUp(self):
        import psycopg
        from psycopg.types.json import Jsonb
        self.db = psycopg.connect(os.environ["STOOLS_AD_USERS_TEST_DSN"], autocommit=True)
        self.addCleanup(self.db.close)
        if self.db.info.dbname != "stools_alias_fixture" or self.one(
            "SELECT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public')"
        ):
            self.fail("This test requires its own empty database")
        db = self.db
        self.addCleanup(db.execute, "DROP SCHEMA IF EXISTS z CASCADE; DROP TABLE IF EXISTS "
                        "app_user, siem_logon, ksc_host, vm_host_group, asset_group_gpo, asset_group_member, "
                        "asset_group, asset_user_observation, asset_user, ad_snapshot, ad_domain, fixture_dirty CASCADE; "
                        "DROP FUNCTION IF EXISTS fixture_mark_dirty()")
        db.execute("""
            CREATE TABLE ad_domain (id int PRIMARY KEY, sid text UNIQUE, dns_root text, netbios text, dn text);
            CREATE TABLE ad_snapshot (id int PRIMARY KEY, domain_id int REFERENCES ad_domain, summary_json text);
            CREATE TABLE asset_user (id int PRIMARY KEY, sid text, sam text, upn text, domain text, display_name text,
                                     name_key text, local boolean, merged_into int REFERENCES asset_user);
            CREATE TABLE asset_user_observation (id int PRIMARY KEY, user_id int REFERENCES asset_user,
                                                 source text, source_key text, data jsonb, UNIQUE(source,source_key));
            CREATE TABLE asset_group (id int PRIMARY KEY, group_key text UNIQUE, name text, domain text, local boolean);
            CREATE TABLE asset_group_member (id int PRIMARY KEY, group_id int REFERENCES asset_group,
                  user_id int REFERENCES asset_user, member_kind text, member_sid text, member_name text, member_domain text);
            CREATE TABLE asset_group_gpo (id int, group_id int REFERENCES asset_group, gpo_dn text);
            CREATE TABLE vm_host_group (id int, member_name text, member_domain text, member_sid text,
                                        member_local boolean, member_system boolean, member_type text);
            CREATE TABLE ksc_host (id int PRIMARY KEY, name text, domain text, extra_json text);
            CREATE TABLE siem_logon (id int PRIMARY KEY, scope text, user_id int REFERENCES asset_user,
                 "user" text, domain text, src_host text, src_ip text, dst_host text, dst_ip text, key text UNIQUE);
            CREATE TABLE app_user (id int PRIMARY KEY, login text);
            CREATE SCHEMA z;
            CREATE TABLE z.history (id int PRIMARY KEY, memo text, mentions text[], payload jsonb);
            CREATE TABLE z.collisions (name text UNIQUE);
            CREATE UNIQUE INDEX collision_hash ON z.collisions ((md5(name))) WHERE name <> '';
            CREATE TABLE fixture_dirty (id int PRIMARY KEY);
            CREATE FUNCTION fixture_mark_dirty() RETURNS trigger LANGUAGE plpgsql AS $trigger$
            BEGIN
                INSERT INTO fixture_dirty VALUES (NEW.id) ON CONFLICT DO NOTHING;
                RETURN NEW;
            END
            $trigger$;
            CREATE TRIGGER assets_dirty AFTER UPDATE ON asset_user FOR EACH ROW EXECUTE FUNCTION fixture_mark_dirty()
        """)
        for i, dns in enumerate(("north", "south"), 1):
            db.execute("INSERT INTO ad_domain VALUES (%s,%s,%s,%s,%s)",
                       (i, "domain-%s" % i, dns+".test", dns.upper(), "DC="+dns+",DC=test"))
        db.execute("INSERT INTO ad_snapshot VALUES (1,1,%s)", (ad.pack({"baseDn": NORTH}),))
        for i, realm, display, dn in ((1, "north", "First Person", ALICE), (2, "south", "Second Person", BOB)):
            email = "legacy%d@example.test" % i
            principal = "wave-"+realm+"@upn.example"
            facts = {"sam": "wave", "dn": dn, "domain": realm+".test", "display_name": display,
                     "mail": email, "upn": principal, "sid": "S-1-5-21-9-%d" % i}
            if i == 1:
                facts.update(manager=BOB, manager_name="Second Person")
            db.execute("INSERT INTO asset_user VALUES (%s,%s,'wave',%s,%s,%s,%s,false,NULL)",
                       (i, facts["sid"], principal, realm+".test", display, realm+r".test\wave"))
            db.execute("INSERT INTO asset_user_observation VALUES (%s,%s,'ad',%s,%s)", (i, i, facts["sid"], Jsonb(facts)))
        db.execute("INSERT INTO asset_user VALUES (3,'local-sid','wave',NULL,'LOCAL','First Person','local:host:wave',true,NULL)")
        db.execute("INSERT INTO asset_user VALUES (4,'','oldalias',NULL,'north.test','First Alias','north.test\\oldalias',false,1)")
        db.execute("INSERT INTO asset_group VALUES (8,'d:north.test:g1','Policy Readers','north.test',false)")
        db.execute("INSERT INTO asset_group_member VALUES (1,8,1,'user','S-1-5-21-9-1','wave','north.test')")
        db.execute("INSERT INTO asset_group_gpo VALUES (1,8,%s)", ("CN={abc},CN=Policies,CN=System,DC=north,DC=test",))
        links = {"users":[{"sam":"wave","domain":"SOUTH"}, {"sam":"wave","domain":"LOCAL","local":True}],
                 "groups":[{"name":"Policy Readers","dn":"CN=Policy Readers,"+NORTH}]}
        db.execute("INSERT INTO ksc_host VALUES (5,'pc.north.test','north.test',%s)", (ad.pack(links),))
        db.execute("INSERT INTO vm_host_group VALUES (1,'wave','south.test','S-1-5-21-9-2',false,false,'account'), "
                   "(2,'wave','LOCAL','local-sid',true,false,'account'), (3,'oldalias','north.test','g2',false,false,'group')")
        db.execute("INSERT INTO app_user VALUES (9,'wave')")
        key = ad.digest(["office","wave","north.test","pc01","","srv",""])
        db.execute("""INSERT INTO siem_logon VALUES (7,'office',1,'wave','north.test','pc01','','srv','',%s)""", (key,))
        nk = r"north.test\wave"
        db.execute("INSERT INTO asset_user_observation VALUES (3,1,'siem',%s,%s)",
                   (ad.digest(["office", nk]), Jsonb({"sam":"wave","domain":"north.test","name_key":nk})))
        db.execute("INSERT INTO asset_user_observation VALUES (4,1,'ksc',%s,%s)",
                   ("22:"+nk, Jsonb({"sam":"wave","domain":"north.test","name_key":nk})))
        payload = {"archived":{"objectClass":["person","user"], "sAMAccountName":["forgotten"],
                              "distinguishedName":["CN=Archived,"+NORTH], "givenName":["Unused"], "sn":["Legacy"],
                              "mail":["forgotten@example.test"], "canonicalName":"north.test/Office/Team, East/Archived"},
                   "dynamic":{ALICE:"reference"}, "credential":"wave-north@upn.example",
                   "amount":Decimal("1.2345678901234567890123")}
        db.execute("INSERT INTO z.history VALUES (1,%s,%s,%s::jsonb)",
                   (r"NORTH\wave / SOUTH\wave / oldalias", [ALICE,BOB], ad.pack(payload)))
        db.execute("INSERT INTO z.collisions VALUES (%s),(%s)", (r"NORTH\wave",r"north\wave"))

    def one(self, sql):
        return self.db.execute(sql).fetchone()[0]

    def scoped(self, apply):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return ad.run(self.db, POOL, apply)

    def test_full_transaction(self):
        import psycopg
        self.assertGreater(self.scoped(False), 0)
        self.assertEqual(self.one("SELECT sam FROM asset_user WHERE id=1 LIMIT 1"), "wave")
        self.db.execute("CREATE TABLE z.tight (username varchar(6), domain text)")
        self.db.execute("INSERT INTO z.tight VALUES ('wave','north.test'),('wave','south.test')")
        with self.assertRaisesRegex(ad.Problem, r"z\.tight\.username: строк 2"):
            self.scoped(True)
        self.assertEqual(self.one("SELECT count(*) FROM fixture_dirty"), 0)
        self.db.execute("DROP TABLE z.tight")
        with self.assertRaisesRegex(ad.Problem, "collision_hash"):
            self.scoped(True)
        self.assertEqual(self.one("SELECT netbios FROM ad_domain WHERE id=1 LIMIT 1"), "NORTH")
        self.assertEqual(self.one("SELECT sam FROM asset_user WHERE id=1 LIMIT 1"), "wave")
        self.db.execute("DELETE FROM z.collisions WHERE name=%s", (r"north\wave",))
        preview = self.scoped(False)
        # A constraint on a late table must roll back earlier target updates, including trigger writes.
        self.db.execute("ALTER TABLE z.collisions ADD CHECK (name NOT LIKE 'CORP%')")
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.scoped(True)
        self.assertEqual(self.one("SELECT sam FROM asset_user WHERE id=1 LIMIT 1"), "wave")
        self.assertEqual(self.one("SELECT count(*) FROM fixture_dirty"), 0)
        self.db.execute("ALTER TABLE z.collisions DROP CONSTRAINT collisions_name_check")
        self.assertEqual(self.scoped(True), preview)
        self.assertGreater(self.one("SELECT count(*) FROM fixture_dirty"), 0)
        self.assertEqual(self.one("SELECT count(*) FROM asset_user"), 4)
        users = self.db.execute("SELECT sam,upn,domain,name_key FROM asset_user ORDER BY id LIMIT 4").fetchall()
        for pos,account in ((0,POOL[0]), (1,POOL[1]), (3,POOL[0])):
            self.assertEqual(users[pos], (account.login, account.upn, ad.DNS, account.key))
        self.assertEqual(users[2][0], "wave")
        self.assertEqual(self.one("SELECT login FROM app_user WHERE id=9 LIMIT 1"), "wave")
        contacts = [x[0] for x in self.db.execute("SELECT data FROM asset_user_observation WHERE source='ad' ORDER BY id LIMIT 2")]
        self.assertEqual([x["mail"] for x in contacts], [a.email for a in POOL])
        self.assertEqual(contacts[0]["manager"], contacts[1]["dn"])
        self.assertEqual(contacts[0]["manager_name"], "Anna Petrova")
        self.assertTrue(contacts[0]["dn"].startswith("CN=Sergey Ivanov,OU=OU-"))
        self.assertNotEqual(contacts[0]["dn"].split(",",1)[1], contacts[1]["dn"].split(",",1)[1])
        self.assertEqual(self.db.execute("SELECT group_id,user_id,member_name,member_domain FROM asset_group_member LIMIT 1").fetchone(),
                         (8,1,"SIvanov",ad.DNS))
        self.assertEqual(self.one("SELECT gpo_dn FROM asset_group_gpo LIMIT 1"), "CN={abc},CN=Policies,CN=System,"+ad.BASE_DN)
        self.assertEqual(self.db.execute("SELECT member_name,member_domain FROM vm_host_group ORDER BY id LIMIT 3").fetchall(),
                         [("APetrova",ad.DNS), ("wave","LOCAL"), ("oldalias",ad.DNS)])
        self.assertEqual(self.one("SELECT group_key FROM asset_group LIMIT 1"), "d:"+ad.DNS+":g1")
        ksc = ad.unpack(self.one("SELECT extra_json FROM ksc_host LIMIT 1"))
        self.assertEqual([u["sam"] for u in ksc["users"]], ["APetrova","wave"])
        self.assertEqual(ksc["users"][0]["mail"], POOL[1].email)
        self.assertEqual(ksc["groups"][0]["dn"], "CN=Policy Readers,"+contacts[0]["dn"].split(",",1)[1])
        self.assertEqual(self.one("SELECT key FROM siem_logon LIMIT 1"),
                         ad.digest(["office","sivanov",ad.DNS,"pc01","","srv",""]))
        self.assertEqual(self.one("SELECT source_key FROM asset_user_observation WHERE source='siem' LIMIT 1"),
                         ad.digest(["office",POOL[0].key]))
        self.assertEqual(self.one("SELECT source_key FROM asset_user_observation WHERE source='ksc' LIMIT 1"), "22:"+POOL[0].key)
        memo, mentions, payload = self.db.execute("SELECT memo,mentions,payload FROM z.history LIMIT 1").fetchone()
        self.assertEqual(memo, r"CORP\SIvanov / CORP\APetrova / SIvanov")
        self.assertEqual(mentions, [c["dn"] for c in contacts])
        self.assertIn(contacts[0]["dn"], payload["dynamic"])
        self.assertEqual(payload["amount"], Decimal("1.2345678901234567890123"))
        self.assertEqual(payload["credential"], "wave-north@upn.example")
        archived = payload["archived"]
        self.assertEqual(archived["sAMAccountName"], ["SIvanov2"])
        self.assertEqual(archived["canonicalName"], ad.canonical_path(archived["distinguishedName"][0]))
        self.assertEqual(archived["mail"], ["SIvanov2@somemail.com"])
        self.assertEqual(archived["userPrincipalName"], "SIvanov2@maindomain.ru")
        self.assertEqual(self.scoped(True), 0)


if __name__ == "__main__":
    unittest.main()
