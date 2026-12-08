"""[ours] Real-world test set of about 120 public CTI reports over the 25 D2 groups (about 5 per group).

The old 34-report set (cta.realworld_fetch / runs/realworld) is not changed; its texts are copied in as they are.
Ground truth = the group that the publisher itself names. D2's own labels are noisy (keyword-labelled), so the real
group is used, and the report says where D2's label means something else (Scarab = Scarab ransomware, as in D2).

  python -m cta.realworld120 fetch            -> runs/realworld120/reports/<id>.txt, sources.json
  python -m cta.realworld120 check            -> adds 'names_group' and D2 overlap to sources.json
Only HTTP GETs of public pages; nothing is sent anywhere.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
import time
from pathlib import Path

import requests

from cta.realworld_fetch import UA, text_of

SERVICE = Path(__file__).resolve().parents[1]
OLD = SERVICE / "runs" / "realworld"
OUT = SERVICE / "runs" / "realworld120"

# Names each publisher may use for the group (to check that the page really attributes to it).
ALIASES = {
    "FIN7": ["fin7", "carbanak", "carbon spider", "sangria tempest"],
    "Waterbug": ["turla", "waterbug", "snake", "venomous bear", "secret blizzard", "uroburos", "krypton"],
    "SEA": ["syrian electronic army"],
    "APT28": ["apt28", "fancy bear", "sednit", "sofacy", "strontium", "forest blizzard", "pawn storm", "fighting ursa"],
    "Hidden Cobra": ["lazarus", "hidden cobra", "diamond sleet", "apt38", "andariel", "zinc"],
    "Silence": ["silence"],
    "MageCart": ["magecart"],
    "Rocke": ["rocke", "iron group"],
    "Patchwork": ["patchwork", "dropping elephant", "monsoon", "chinastrats"],
    "TwoForOne": ["platinum", "twoforone"],
    "Tick": ["tick", "bronze butler", "redbaldknight"],
    "Quedagh": ["quedagh", "blackenergy", "sandworm", "telebots", "apt44", "voodoo bear"],
    "Scarab": ["scarab"],
    "MuddyWater": ["muddywater", "mercury", "seedworm", "static kitten", "mango sandstorm"],
    "APT29": ["apt29", "cozy bear", "nobelium", "midnight blizzard", "dukes"],
    "Energetic Bear": ["energetic bear", "dragonfly", "crouching yeti", "berserk bear", "havex"],
    "Nitro": ["nitro"],
    "TA505": ["ta505", "clop", "lace tempest"],
    "APT1": ["apt1", "comment crew", "61398"],
    "Darkhotel": ["darkhotel", "dubnium"],
    "Winnti Group": ["winnti", "apt41", "wicked panda", "barium"],
    "蔓灵花": ["bitter", "ta397", "apt-c-08", "hazy tiger"],
    "Molerats": ["molerats", "gaza cybergang", "ta402", "extreme jackal"],
    "APT10": ["apt10", "menupass", "stone panda", "cicada", "cloud hopper", "potassium"],
    "Lamberts": ["lamberts", "longhorn"],
}

# New reports (id, group, publisher, url). Candidates: some may fail to load or be rejected by `check`.
NEW = [
    # FIN7
    ("fin7_mandiant_2022", "FIN7", "Mandiant", "https://cloud.google.com/blog/topics/threat-intelligence/evolution-of-fin7"),
    ("fin7_mandiant_2018", "FIN7", "Mandiant", "https://cloud.google.com/blog/topics/threat-intelligence/fin7-pursuing-an-enigmatic-and-evasive-global-criminal-operation"),
    ("fin7_trendmicro_2021", "FIN7", "Trend Micro", "https://www.trendmicro.com/en_us/research/21/d/carbanak-and-fin7-attack-techniques.html"),
    ("fin7_silentpush_2024", "FIN7", "Silent Push", "https://www.silentpush.com/blog/fin7/"),
    ("fin7_blackpoint_2024", "FIN7", "Blackpoint Cyber", "https://blackpointcyber.com/wp-content/uploads/2024/09/FIN7-Threat-Profile_Adversary-Pursuit-Group-Blackpoint-Cyber_2024Q3.pdf"),
    # Waterbug (Turla)
    ("turla_cisa_2023", "Waterbug", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-129a"),
    ("turla_trendmicro_2023", "Waterbug", "Trend Micro", "https://www.trendmicro.com/en_us/research/23/i/examining-the-activities-of-the-turla-group.html"),
    ("turla_eset_2020", "Waterbug", "ESET", "https://www.welivesecurity.com/2020/05/26/agentbtz-comratv4-ten-year-journey/"),
    ("turla_eset_2019", "Waterbug", "ESET", "https://www.welivesecurity.com/2019/05/29/turla-powershell-usage/"),
    ("turla_cisa_2020", "Waterbug", "CISA", "https://www.cisa.gov/news-events/analysis-reports/ar20-303a"),
    # SEA
    ("sea_citizenlab_2011", "SEA", "Citizen Lab", "https://deibert.citizenlab.ca/?p=1422"),
    ("sea_cfr", "SEA", "Council on Foreign Relations", "https://www.cfr.org/cyber-operations/syrian-electronic-army"),
    ("sea_doj_2016", "SEA", "US Department of Justice", "https://www.justice.gov/opa/pr/computer-hacking-conspiracy-charges-unsealed-against-members-syrian-electronic-army"),
    ("sea_scmagazine_2014", "SEA", "SC Magazine (IntelCrawler report)", "https://www.scworld.com/news/what-the-sea-stole-from-mccains-office-and-much-more-compiled-in-report"),
    ("sea_opennet_2011", "SEA", "Information Warfare Monitor", "https://opennet.net/node/2575"),
    # APT28
    ("apt28_microsoft_2024", "APT28", "Microsoft", "https://www.microsoft.com/en-us/security/blog/2024/04/22/analyzing-forest-blizzards-custom-post-compromise-tool-for-exploiting-cve-2022-38028-to-obtain-credentials/"),
    ("apt28_cisa_2024", "APT28", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-059a"),
    ("apt28_unit42_2018", "APT28", "Unit 42", "https://unit42.paloaltonetworks.com/unit42-sofacy-groups-parallel-attacks/"),
    ("apt28_eset_2016", "APT28", "ESET", "https://www.welivesecurity.com/2016/10/20/new-eset-research-paper-puts-sednit-under-the-microscope/"),
    # Hidden Cobra (Lazarus)
    ("lazarus_eset_2020", "Hidden Cobra", "ESET", "https://www.welivesecurity.com/2020/11/16/lazarus-supply-chain-attack-south-korea/"),
    ("lazarus_eset_2022", "Hidden Cobra", "ESET", "https://www.welivesecurity.com/2022/09/30/amazon-themed-campaigns-lazarus-netherlands-belgium/"),
    ("lazarus_securelist_2023", "Hidden Cobra", "Kaspersky", "https://securelist.com/the-lazarus-group-deathnote-campaign/109490/"),
    ("lazarus_zscaler_2024", "Hidden Cobra", "Zscaler", "https://www.zscaler.com/blogs/security-research/naver-ending-game-lazarus-apt"),
    # Silence
    ("silence_sophos_2019", "Silence", "Sophos", "https://news.sophos.com/en-us/2019/08/22/the-silence-hacking-crew-grows-louder/"),
    ("silence_certfr_2020", "Silence", "CERT-FR (ANSSI)", "https://www.cert.ssi.gouv.fr/uploads/CERTFR-2020-CTI-007.pdf"),
    ("silence_groupib_2019pdf", "Silence", "Group-IB", "https://go.group-ib.com/hubfs/report/group-ib-silence-2-0-going-global-threat-research-2019-en.pdf"),
    ("silence_securelist_2017", "Silence", "Kaspersky", "https://securelist.com/the-silence/83009/"),
    ("silence_certeu_2019", "Silence", "CERT-EU", "https://cert.europa.eu/static/MEMO/2019/TLP-WHITE-CERT-EU-MEMO-191025-1.pdf"),
    # MageCart
    ("magecart_akamai_2023", "MageCart", "Akamai", "https://www.akamai.com/blog/security-research/magecart-new-technique-404-pages-skimmer"),
    ("magecart_malwarebytes_2022", "MageCart", "Malwarebytes", "https://www.malwarebytes.com/blog/threat-intelligence/2022/10/magecart-industrializes-the-skimming-of-credit-cards"),
    ("magecart_trendmicro_2019", "MageCart", "Trend Micro", "https://www.trendmicro.com/en_us/research/19/i/fin6-compromised-e-commerce-platform-via-magecart-to-inject-credit-card-skimmers-into-thousands-of-online-shops.html"),
    ("magecart_jscrambler_2024", "MageCart", "Jscrambler", "https://jscrambler.com/blog/magecart-attack-what-is-it-and-how-to-prevent-it"),
    # Rocke
    ("rocke_talos_2018", "Rocke", "Cisco Talos", "https://blog.talosintelligence.com/rocke-champion-of-monero-miners/"),
    ("rocke_anomali_2019", "Rocke", "Anomali", "https://www.anomali.com/blog/rocke-evolves-its-arsenal-with-a-new-malware-family-written-in-golang"),
    ("rocke_unit42_2019b", "Rocke", "Unit 42", "https://unit42.paloaltonetworks.com/rocke-group-actively-targeting-the-cloud/"),
    ("rocke_talos_2019", "Rocke", "Cisco Talos", "https://blog.talosintelligence.com/rocke-and-its-associated-malware/"),
    # Patchwork
    ("patchwork_forcepoint_2016", "Patchwork", "Forcepoint", "https://www.forcepoint.com/blog/x-labs/monsoon-analysis-apt-campaign"),
    ("patchwork_unit42_2018", "Patchwork", "Unit 42", "https://unit42.paloaltonetworks.com/unit42-patchwork-continues-deliver-badnews-indian-subcontinent/"),
    ("patchwork_trendmicro_2017", "Patchwork", "Trend Micro", "https://documents.trendmicro.com/assets/tech-brief-untangling-the-patchwork-cyberespionage-group.pdf"),
    ("patchwork_cymmetria_2016", "Patchwork", "Cymmetria", "https://www.cymmetria.com/patchwork-targeted-attack/"),
    ("patchwork_zscaler_2024", "Patchwork", "Zscaler", "https://www.zscaler.com/blogs/security-research/patchwork-apt"),
    # TwoForOne (PLATINUM)
    ("platinum_securelist_2019", "TwoForOne", "Kaspersky", "https://securelist.com/titanium-the-platinum-group-strikes-again/94961/"),
    ("platinum_microsoft_2017", "TwoForOne", "Microsoft", "https://www.microsoft.com/en-us/security/blog/2017/06/07/platinum-continues-to-evolve-find-ways-to-maintain-invisibility/"),
    ("platinum_microsoft_2016", "TwoForOne", "Microsoft", "https://download.microsoft.com/download/2/2/5/225BFE3E-E1DE-4F5B-A77B-71200928D209/Platinum%20feature%20article%20-%20Targeted%20attacks%20in%20South%20and%20Southeast%20Asia%20April%202016.pdf"),
    ("platinum_securelist_2018", "TwoForOne", "Kaspersky", "https://securelist.com/platinum-is-back/91135/?old"),
    # Tick
    ("tick_secureworks_2017", "Tick", "Secureworks", "https://www.secureworks.com/research/bronze-butler-targets-japanese-businesses"),
    ("tick_unit42_2017", "Tick", "Unit 42", "https://unit42.paloaltonetworks.com/unit42-tick-group-continues-attacks/"),
    ("tick_unit42_2018", "Tick", "Unit 42", "https://unit42.paloaltonetworks.com/unit42-tick-group-weaponized-secure-usb-drives-target-air-gapped-critical-systems/"),
    ("tick_trendmicro_2019", "Tick", "Trend Micro", "https://documents.trendmicro.com/assets/pdf/Operation-ENDTRADE-TICK-s-Multi-Stage-Backdoors-for-Attacking-Industries-and-Stealing-Classified-Data.pdf"),
    # Quedagh (BlackEnergy / Sandworm)
    ("quedagh_securelist_2014", "Quedagh", "Kaspersky", "https://securelist.com/be2-custom-plugins-router-abuse-and-target-profiles/67353/"),
    ("quedagh_eset_2016b", "Quedagh", "ESET", "https://www.welivesecurity.com/2016/01/04/blackenergy-trojan-strikes-again-attacks-ukrainian-electric-power-industry/"),
    ("quedagh_cisa_2016", "Quedagh", "CISA", "https://www.cisa.gov/news-events/ics-alerts/ir-alert-h-16-056-01"),
    ("quedagh_mandiant_2024", "Quedagh", "Mandiant", "https://cloud.google.com/blog/topics/threat-intelligence/apt44-unearthing-sandworm"),
    ("quedagh_fsecure_2014", "Quedagh", "F-Secure", "https://blog-assets.f-secure.com/wp-content/uploads/2019/10/15163408/BlackEnergy_Quedagh.pdf"),
    # Scarab (in D2: the Scarab ransomware)
    ("scarab_securityaffairs_2017", "Scarab", "Security Affairs", "https://securityaffairs.com/65973/malware/scarab-ransomware-necurs-botnet.html"),
    ("scarab_forcepoint_2017", "Scarab", "Forcepoint", "https://www.forcepoint.com/blog/x-labs/massive-email-campaign-sends-scarab-ransomware"),
    ("scarab_mta_2017", "Scarab", "malware-traffic-analysis.net", "https://malware-traffic-analysis.net/2017/11/23/index.html"),
    ("scarab_eset_2023", "Scarab", "ESET", "https://www.welivesecurity.com/en/eset-research/scarabs-colon-izing-vulnerable-servers/"),
    ("scarab_thehackernews_2017", "Scarab", "The Hacker News", "https://thehackernews.com/2017/11/necrus-scarab-ransomware.html"),
    # MuddyWater
    ("muddywater_unit42_2017", "MuddyWater", "Unit 42", "https://unit42.paloaltonetworks.com/unit42-muddying-the-water-targeted-attacks-in-the-middle-east/"),
    ("muddywater_securelist_2018", "MuddyWater", "Kaspersky", "https://securelist.com/muddywater/88059/"),
    ("muddywater_microsoft_2023", "MuddyWater", "Microsoft", "https://www.microsoft.com/en-us/security/blog/2023/04/07/mercury-and-dev-1084-destructive-attack-on-hybrid-environment/"),
    ("muddywater_trendmicro_2021", "MuddyWater", "Trend Micro", "https://www.trendmicro.com/en_us/research/21/c/earth-vetala---muddywater-continues-to-target-organizations-in-t.html"),
    # APT29
    ("apt29_eset_2019", "APT29", "ESET", "https://www.welivesecurity.com/2019/10/17/operation-ghost-dukes-never-left/"),
    ("apt29_mandiant_2024", "APT29", "Mandiant", "https://cloud.google.com/blog/topics/threat-intelligence/apt29-wineloader-german-political-parties"),
    ("apt29_microsoft_2024b", "APT29", "Microsoft", "https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/"),
    # Energetic Bear
    ("energeticbear_securelist_2018", "Energetic Bear", "Kaspersky", "https://securelist.com/energetic-bear-crouching-yeti/85345/"),
    ("energeticbear_securelist_2014", "Energetic Bear", "Kaspersky", "https://securelist.com/energetic-bear-more-like-a-crouching-yeti/65240/"),
    ("energeticbear_cisa_2014", "Energetic Bear", "CISA (ICS-CERT)", "https://www.cisa.gov/news-events/ics-alerts/ics-alert-14-176-02a"),
    ("energeticbear_cisa_2022", "Energetic Bear", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-083a"),
    # Nitro
    ("nitro_symantec_2011", "Nitro", "Symantec", "https://docs.broadcom.com/doc/the-nitro-attacks-stealing-secrets-11-en"),
    ("nitro_darkreading_2011", "Nitro", "Dark Reading", "https://www.darkreading.com/cyberattacks-data-breaches/nitro-malware-targeted-chemical-companies"),
    ("nitro_eweek_2011", "Nitro", "eWeek", "https://www.eweek.com/security/nitro-cyber-spying-campaign-stole-data-from-chemical-defense-companies/"),
    ("nitro_itpro_2011", "Nitro", "ITPro", "https://www.itpro.com/637072/nitro-attacks-hit-chemical-industry"),
    ("nitro_securityweek_2011", "Nitro", "SecurityWeek", "https://www.securityweek.com/coordinated-cyber-attacks-hit-chemical-and-defense-firms"),
    # TA505
    ("ta505_proofpoint_2017", "TA505", "Proofpoint", "https://www.proofpoint.com/us/threat-insight/post/threat-actor-profile-ta505-dridex-globeimposter"),
    ("ta505_trendmicro_2019", "TA505", "Trend Micro", "https://www.trendmicro.com/en_us/research/19/f/shifting-tactics-breaking-down-ta505-groups-use-of-html-rats-and-other-techniques-in-latest-campaigns.html"),
    ("ta505_proofpoint_2019", "TA505", "Proofpoint", "https://www.proofpoint.com/us/blog/threat-insight/ta505-distributes-new-sdbbot-remote-access-trojan-get2-downloader"),
    ("ta505_microsoft_2023", "TA505", "Microsoft", "https://www.microsoft.com/en-us/security/blog/2023/07/12/storm-0978-attacks-reveal-financial-and-espionage-motives/"),
    ("ta505_certfr_2020", "TA505", "CERT-FR (ANSSI)", "https://www.cert.ssi.gouv.fr/uploads/CERTFR-2020-CTI-006.pdf"),
    # APT1
    ("apt1_doj_2014", "APT1", "US Department of Justice", "https://www.justice.gov/opa/pr/us-charges-five-chinese-military-hackers-cyber-espionage-against-us-corporations-and-labor"),
    ("apt1_cfr", "APT1", "Council on Foreign Relations", "https://www.cfr.org/cyber-operations/pla-unit-61398"),
    ("apt1_mandiant_blog_2013", "APT1", "Mandiant", "https://cloud.google.com/blog/topics/threat-intelligence/mandiant-exposes-apt1-chinas-cyber-espionage-units"),
    ("apt1_symantec_2013", "APT1", "Symantec", "https://www.security.com/threat-intelligence/apt1-qa-attacks-comment-crew"),
    # Darkhotel
    ("darkhotel_securelist_2014", "Darkhotel", "Kaspersky", "https://securelist.com/the-darkhotel-apt/66779/"),
    ("darkhotel_bitdefender_2017", "Darkhotel", "Bitdefender", "https://www.bitdefender.com/en-us/blog/businessinsights/inexsmar-an-unusual-darkhotel-campaign"),
    ("darkhotel_zscaler_2020", "Darkhotel", "Zscaler", "https://www.zscaler.com/blogs/security-research/new-darkhotel-apt-attack-chain-identified"),
    # Winnti Group
    ("winnti_eset_2019a", "Winnti Group", "ESET", "https://www.welivesecurity.com/2019/03/11/gaming-industry-scope-attackers-asia/"),
    ("winnti_eset_2019b", "Winnti Group", "ESET", "https://www.welivesecurity.com/2019/10/21/winnti-group-skip20-backdoor-microsoft-sql-server/"),
    ("winnti_eset_2020b", "Winnti Group", "ESET", "https://www.welivesecurity.com/2020/05/21/no-game-over-winnti-group/"),
    ("winnti_securelist_2013", "Winnti Group", "Kaspersky", "https://securelist.com/winnti-more-than-just-a-game/37029/"),
    # Bitter (蔓灵花)
    ("bitter_proofpoint_2025", "蔓灵花", "Proofpoint", "https://www.proofpoint.com/us/blog/threat-insight/bitter-end-unraveling-eight-years-espionage-antics-part-one"),
    ("bitter_forcepoint_2016", "蔓灵花", "Forcepoint", "https://www.forcepoint.com/blog/x-labs/bitter-targeted-attack-against-pakistan"),
    ("bitter_talos_2022", "蔓灵花", "Cisco Talos", "https://blog.talosintelligence.com/bitter-apt-adds-bangladesh-to-their/"),
    ("bitter_vb_2025", "蔓灵花", "Virus Bulletin (Proofpoint/Threatray)", "https://www.virusbulletin.com/uploads/pdf/conference/vb2025/papers/The-Bitter-end-unravelling-8-years-of-APT-antics.pdf"),
    # Molerats
    ("molerats_mandiant_2012", "Molerats", "Mandiant (FireEye)", "https://cloud.google.com/blog/topics/threat-intelligence/operation-molerats-middle-east-cyber-attacks-using-poison-ivy"),
    ("molerats_cybereason_2020", "Molerats", "Cybereason", "https://www.cybereason.com/blog/new-malware-arsenal-abusing-cloud-platforms-in-middle-east-espionage-campaign"),
    ("molerats_zscaler_2021", "Molerats", "Zscaler", "https://www.zscaler.com/blogs/security-research/new-espionage-attack-molerats-apt-targeting-users-middle-east"),
    ("molerats_unit42_2020", "Molerats", "Unit 42", "https://unit42.paloaltonetworks.com/molerats-delivers-spark-backdoor/"),
    ("molerats_proofpoint_2021", "Molerats", "Proofpoint", "https://www.proofpoint.com/us/blog/threat-insight/ugg-boots-4-sale-tale-palestinian-aligned-espionage"),
    # APT10
    ("apt10_unit42_2017", "APT10", "Unit 42", "https://unit42.paloaltonetworks.com/unit42-menupass-returns-new-malware-new-attacks-japanese-academics-organizations/"),
    ("apt10_doj_2018", "APT10", "US Department of Justice", "https://www.justice.gov/opa/pr/two-chinese-hackers-associated-ministry-state-security-charged-global-computer-intrusion"),
    ("apt10_pwc_2017", "APT10", "PwC / BAE Systems", "https://www.pwc.co.uk/cyber-security/pdf/pwc-uk-operation-cloud-hopper-technical-annex-april-2017.pdf"),
    ("apt10_symantec_2022", "APT10", "Symantec", "https://www.security.com/threat-intelligence/cicada-apt10-china-ngo-government-attacks"),
    ("apt10_cybereason_2019", "APT10", "Cybereason", "https://www.cybereason.com/blog/research/a-new-ploutus-variant"),
    # Lamberts (Longhorn)
    ("lamberts_symantec_2017", "Lamberts", "Symantec", "https://www.security.com/threat-intelligence/longhorn-cyberespionage-vault7"),
    ("lamberts_securityweek_2017", "Lamberts", "SecurityWeek", "https://www.securityweek.com/wikileaks-cia-files-linked-espionage-group"),
    ("lamberts_darkreading_2017", "Lamberts", "Dark Reading", "https://www.darkreading.com/cyberattacks-data-breaches/cia-linked-hacking-tools-tied-to-longhorn-cyber-espionage-group"),
    ("lamberts_softpedia_2017", "Lamberts", "Softpedia News", "https://news.softpedia.com/news/kaspersky-had-been-tracking-longhorn-hacker-group-too-called-it-the-lamberts-514788.shtml"),
    ("lamberts_eweek_2017", "Lamberts", "eWeek", "https://www.eweek.com/security/symantec-links-vault-7-tools-with-longhorn-attacks-ongoing-since-2011/"),
    # --- second round (groups still under 5 after the first round) ---
    ("magecart_akamai_2023a", "MageCart", "Akamai", "https://www.akamai.com/blog/security-research/new-magecart-hides-behind-legit-domains"),
    ("magecart_akamai_2023b", "MageCart", "Akamai", "https://www.akamai.com/blog/security-research/2023/oct/magecart-new-technique-404-pages-skimmer"),
    ("magecart_akamai_2023c", "MageCart", "Akamai", "https://www.akamai.com/blog/security/magecart-attack-disguised-as-google-tag-manager"),
    ("magecart_trendmicro_2019b", "MageCart", "Trend Micro", "https://www.trendmicro.com/en_us/research/19/a/new-magecart-attack-delivered-through-compromised-advertising-supply-chain.html"),
    ("darkhotel_trellix_2021", "Darkhotel", "Trellix", "https://www.trellix.com/blogs/research/suspected-darkhotel-apt-activity-update/"),
    ("darkhotel_bitdefender_2017b", "Darkhotel", "Bitdefender", "https://www.bitdefender.com/en-us/blog/labs/inexsmar-an-unusual-darkhotel-campaign"),
    ("darkhotel_securityweek_2014", "Darkhotel", "SecurityWeek", "https://www.securityweek.com/darkhotel-attackers-target-business-travelers-hotel-networks"),
    ("darkhotel_kaspersky_pr_2014", "Darkhotel", "Kaspersky", "https://www.kaspersky.com/about/press-releases/2014_kaspersky-lab-sheds-light-on--darkhotels--where-business-executives-fall-prey-to-an-elite-spying-crew"),
    ("rocke_unit42_2020", "Rocke", "Unit 42", "https://unit42.paloaltonetworks.com/pro-ocean-rocke-groups-new-cryptojacking-malware/"),
    ("rocke_unit42_2019c", "Rocke", "Unit 42", "https://unit42.paloaltonetworks.com/rockein-the-netflow/"),
    ("rocke_anomali_2019b", "Rocke", "Anomali", "https://www.anomali.com/blog/rocke-evolves-its-arsenal-with-a-new-malware-family-written-in-golan"),
    ("patchwork_cyble_2024", "Patchwork", "Cyble", "https://cyble.com/blog/patchwork-apt-group-targets-chinese-entities-using-nexe-backdoor/"),
    ("patchwork_securityweek_2016", "Patchwork", "SecurityWeek", "https://www.securityweek.com/monsoon-cyber-espionage-campaign-linked-patchwork-apt"),
    ("patchwork_securityweek_2018", "Patchwork", "SecurityWeek", "https://www.securityweek.com/india-linked-threat-actor-targets-military-political-entities-worldwide"),
    ("apt10_mandiant_2018", "APT10", "Mandiant", "https://cloud.google.com/blog/topics/threat-intelligence/apt10-targeting-japanese-corporations-using-updated-ttps"),
    ("apt10_mandiant_2017", "APT10", "Mandiant", "https://cloud.google.com/blog/topics/threat-intelligence/apt10-menupass-group/"),
    ("apt10_pwc_2017b", "APT10", "PwC / BAE Systems", "https://nki.gov.hu/wp-content/uploads/2017/06/cloud-hopper-report-final-v4.pdf"),
    ("silence_darkreading_2018", "Silence", "Dark Reading", "https://www.darkreading.com/attacks-breaches/silence-group-quietly-emerges-as-new-threat-to-banks/d/d-id/1332742"),
    ("silence_darkreading_2019", "Silence", "Dark Reading", "https://www.darkreading.com/attacks-breaches/silence-apt-group-broadens-attacks-on-banks-gets-more-dangerous/d/d-id/1335596"),
    ("silence_sophos_2019b", "Silence", "Sophos", "https://news.sophos.com/en-us/2019/08/22/the-silence-hacking-crew-grows-louder/"),
    ("apt1_darkreading_2013", "APT1", "Dark Reading", "https://www.darkreading.com/cyberattacks-data-breaches/chinese-military-tied-to-major-cyberespionage-operation"),
    ("apt1_cyble", "APT1", "Cyble", "https://cyble.com/threat-actor-profiles/comment-crew/"),
    ("apt1_mandiant_pdf_2013", "APT1", "Mandiant", "https://www.mandiant.com/sites/default/files/2021-09/mandiant-apt1-report.pdf"),
    ("quedagh_eset_2017", "Quedagh", "ESET", "https://www.welivesecurity.com/2017/06/30/telebots-back-supply-chain-attacks-against-ukraine/"),
    ("quedagh_eset_2022", "Quedagh", "ESET", "https://www.welivesecurity.com/2022/04/12/industroyer2-industroyer-reloaded/"),
    ("lamberts_tomshardware_2017", "Lamberts", "Tom's Hardware", "https://www.tomshardware.com/news/symantec-longhorn-vault-7-cia-tools,34104.html"),
    ("lamberts_betanews_2017", "Lamberts", "BetaNews", "https://betanews.com/2017/04/10/vault-7-cia-longhorn/"),
    ("lamberts_siliconangle_2017", "Lamberts", "SiliconANGLE", "https://siliconangle.com/2017/04/11/alleged-cia-hacking-tools-linked-40-spying-operations-16-countries/"),
    ("apt28_eset_2025", "APT28", "ESET", "https://www.welivesecurity.com/en/eset-research/operation-roundpress/"),
    ("tick_secureworks_2017b", "Tick", "Secureworks", "https://www.secureworks.com/research/bronze-butler-targets-japanese-businesses"),
    ("ta505_trendmicro_2019b", "TA505", "Trend Micro", "https://www.trendmicro.com/en_us/research/19/h/ta505-at-it-again-variety-is-the-spice-of-servhelper-and-flawedammyy.html"),
    ("ta505_proofpoint_2019b", "TA505", "Proofpoint", "https://www.proofpoint.com/us/threat-insight/post/ta505-begins-summer-campaigns-new-pet-malware-downloader-andromut-uae-south"),
    ("ta505_outpost24_2019", "TA505", "Outpost24", "https://outpost24.com/blog/servhelper-evolution-and-new-ta505-campaigns/"),
    ("molerats_cybereason_2020b", "Molerats", "Cybereason", "https://www.cybereason.com/blog/research/new-malware-arsenal-abusing-cloud-platforms-in-middle-east-espionage-campaign"),
    ("scarab_securityweek_2017", "Scarab", "SecurityWeek", "https://www.securityweek.com/necurs-returns-new-scarab-ransomware-campaign"),
    ("scarab_infosecurity_2017", "Scarab", "Infosecurity Magazine", "https://www.infosecurity-magazine.com/news/scarab-ransomware-necurs-spread/"),
    ("sea_darkreading_2014", "SEA", "Dark Reading", "https://www.darkreading.com/cyberattacks-data-breaches/report-phishing-attacks-enabled-sea-to-crack-cnn-s-social-media"),
    ("sea_csoonline_2014", "SEA", "CSO Online", "https://www.csoonline.com/article/2358701/emergency-preparedness/inside-an-attack-by-the-syrian-electronic-army.html"),
    ("sea_networkworld_2013", "SEA", "Network World", "https://www.networkworld.com/article/745086/security-nothing-funny-about-how-the-onion-got-hacked.html"),
    ("winnti_eset_2019c", "Winnti Group", "ESET", "https://www.welivesecurity.com/2019/10/21/winnti-group-skip-2-0-microsoft-sql-server-backdoor/"),
    ("platinum_microsoft_2016b", "TwoForOne", "Microsoft", "https://www.microsoft.com/en-us/security/blog/2016/04/26/digging-deep-for-platinum/"),
    # --- third round ---
    ("magecart_malwarebytes_2022b", "MageCart", "Malwarebytes", "https://www.malwarebytes.com/blog/threat-intelligence/2022/06/client-side-magecart-attacks-still-around-but-more-covert"),
    ("magecart_recordedfuture_2022", "MageCart", "Recorded Future", "https://go.recordedfuture.com/hubfs/reports/cta-2022-0920.pdf"),
    ("magecart_sansec", "MageCart", "Sansec", "https://sansec.io/what-is-magecart"),
    ("magecart_recordedfuture_blog", "MageCart", "Recorded Future", "https://www.recordedfuture.com/magecart-attacks-the-dark-art-fraudsters-use-to-steal-payment-data"),
    ("platinum_securityweek_2019", "TwoForOne", "SecurityWeek", "https://www.securityweek.com/platinum-cyberspies-use-sophisticated-backdoor-attacks/"),
    ("platinum_securityaffairs_2019", "TwoForOne", "Security Affairs", "https://securityaffairs.com/93630/apt/platinum-titanium-backdoor.html"),
    ("platinum_kaspersky_pr_2019", "TwoForOne", "Kaspersky", "https://www.kaspersky.co.uk/about/press-releases/kaspersky-identifies-new-titanium-backdoor-used-for-attacks-by-notorious-platinum-group-in-apac-region"),
    ("tick_sophos_2025", "Tick", "Sophos", "https://www.sophos.com/en-us/blog/bronze-butler-exploits-japanese-asset-management-software-vulnerability"),
    ("tick_trendmicro_2017", "Tick", "Trend Micro", "https://www.trendmicro.com/en_us/research/17/k/redbaldknight-bronze-butler-daserf-backdoor-now-using-steganography.html"),
    ("tick_sophos_2017", "Tick", "Sophos (Secureworks CTU)", "https://www.sophos.com/research/bronze-butler-targets-japanese-businesses"),
    ("winnti_eset_2019d", "Winnti Group", "ESET", "https://www.welivesecurity.com/2019/10/14/connecting-dots-exposing-arsenal-methods-winnti/"),
    ("winnti_eset_2019e", "Winnti Group", "ESET", "https://welivesecurity.com/2019/10/21/winnti-group-skip2-0-microsoft-sql-server-backdoor"),
    ("darkhotel_zscaler_2021", "Darkhotel", "Zscaler", "https://www.zscaler.com/blogs/security-research/new-darkhotel-apt-attack-chain-identified"),
    ("darkhotel_kaspersky_wp_2014", "Darkhotel", "Kaspersky", "https://media.kaspersky.com/jp/pdf/pr/Kaspersky-WP-DARKHOTEL-PR-1002.pdf"),
    ("darkhotel_trellix_2021b", "Darkhotel", "Trellix", "https://www.trellix.com/en-us/about/newsroom/stories/research/suspected-darkhotel-apt-activity-update.html"),
    ("quedagh_securityweek_2014", "Quedagh", "SecurityWeek", "https://www.securityweek.com/blackenergy-malware-used-attacks-against-ukraine-poland-f-secure"),
    ("quedagh_cisa_2022", "Quedagh", "CISA", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-110a"),
    ("molerats_securityweek_2020", "Molerats", "SecurityWeek", "https://www.securityweek.com/molerats-hackers-use-dropbox-google-drive-and-facebook-attacks"),
    ("molerats_proofpoint_2022", "Molerats", "Proofpoint", "https://www.proofpoint.com/us/blog/threat-insight/new-threat-actor-ta402-and-nimbleMamba"),
    # --- English edition of the Kaspersky Darkhotel paper (the /jp/ one is in Japanese) ---
    ("darkhotel_kaspersky_wp_2014en", "Darkhotel", "Kaspersky", "https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2018/03/08070903/darkhotel_kl_07.11.pdf"),
]

# Pages that loaded but are not the report (a redirect to a listing or another article).
WRONG_PAGE = {"darkhotel_kaspersky_wp_2014",  # Japanese text
              "platinum_microsoft_2017", "platinum_microsoft_2016b", "apt1_mandiant_pdf_2013", "apt10_pwc_2017b", "molerats_cybereason_2020", "apt10_cybereason_2019"}
MAX_PER_GROUP, MAX_D2_SHARE = 5, 20.0
# The thinnest pages, dropped to bring 123 down to the planned 120 (a reserve Scarab page refilled one slot).
TRIM = {"apt1_cfr", "magecart_trendmicro_2019b", "scarab_mta_2017", "scarab_infosecurity_2017"}


def get_text(url: str) -> tuple[str, object]:
    try:
        r = requests.get(url, headers=UA, timeout=60)
        if r.ok and (url.lower().endswith(".pdf") or "pdf" in r.headers.get("content-type", "")
                     or r.content[:5] == b"%PDF-"):
            import pymupdf
            doc = pymupdf.open(stream=r.content, filetype="pdf")
            return "\n".join(page.get_text() for page in doc), r.status_code
        return (text_of(r.text) if r.ok else ""), r.status_code
    except requests.RequestException as e:
        return "", type(e).__name__


def fetch(only: set[str]) -> None:
    (OUT / "reports").mkdir(parents=True, exist_ok=True)
    path = OUT / "sources.json"
    record = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    old = json.loads((OLD / "sources.json").read_text(encoding="utf-8"))
    for rid, meta in old.items():                                   # the old set, copied as it is
        if meta.get("ok") and (OLD / "reports" / f"{rid}.txt").exists() and rid not in record:
            shutil.copy(OLD / "reports" / f"{rid}.txt", OUT / "reports" / f"{rid}.txt")
            record[rid] = {**meta, "from": "realworld34"}
    for rid, group, publisher, url in NEW:
        if (only and rid not in only) or (not only and record.get(rid, {}).get("ok")):
            continue
        text, status = get_text(url)
        ok = len(text) > 1500
        if ok:
            (OUT / "reports" / f"{rid}.txt").write_text(text, encoding="utf-8")
        record[rid] = {"group": group, "publisher": publisher, "url": url, "http": status, "chars": len(text),
                       "ok": ok, "from": "new"}
        print(f"{rid:32s} {status} {len(text):7d} {'ok' if ok else 'FAILED'}", flush=True)
        time.sleep(1)
    path.write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")


def clean() -> None:
    """Remove site boilerplate: a line (20+ characters) that occurs in 2+ fetched pages of the same website is menu,
    footer or banner text, not report text. Writes runs/realworld120/clean/<id>.txt (reports/ keeps the raw text)."""
    from collections import defaultdict
    from urllib.parse import urlparse

    from cta.realworld_eval import norm

    record = json.loads((OUT / "sources.json").read_text(encoding="utf-8"))
    canon, first = {}, {}
    for k, v in record.items():                      # the same page fetched twice counts once (first id wins)
        u = urlparse(v["url"])
        c = u.netloc.removeprefix("www.") + u.path.rstrip("/")
        v.pop("duplicate_of", None)
        if c in first and v.get("ok"):
            v["duplicate_of"] = first[c]
        first.setdefault(c, k)
    site = {k: urlparse(v["url"]).netloc.removeprefix("www.") for k, v in record.items()
            if v.get("ok") and not v.get("duplicate_of")}
    lines = {k: (OUT / "reports" / f"{k}.txt").read_text(encoding="utf-8").splitlines() for k in site}
    seen = defaultdict(set)
    for k, ls in lines.items():
        for line in ls:
            n = norm(line)
            if len(n) >= 20:
                seen[(site[k], n)].add(k)
    (OUT / "clean").mkdir(exist_ok=True)
    for k, ls in lines.items():
        keep = [line for line in ls if len(seen.get((site[k], norm(line)), ())) < 2]
        (OUT / "clean" / f"{k}.txt").write_text("\n".join(keep), encoding="utf-8")
        record[k]["clean_chars"] = len("\n".join(keep))
        record[k]["boilerplate_lines_removed"] = len(ls) - len(keep)
    (OUT / "sources.json").write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")
    print("cleaned", len(lines), "reports; removed lines:", sum(record[k]["boilerplate_lines_removed"] for k in lines))


def check() -> None:
    """Does the text name the group (or an alias)? How much of it is already in D2 (word-for-word sentences)?"""
    from cta.realworld_eval import d2_index, overlap

    path = OUT / "sources.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    index, group_of = d2_index()
    for rid, meta in record.items():
        if not meta.get("ok") or meta.get("duplicate_of"):
            continue
        text = (OUT / "clean" / f"{rid}.txt").read_text(encoding="utf-8")
        low = text.lower()
        hits = {a: len(re.findall(r"(?<![a-z0-9])" + re.escape(a) + r"(?![a-z0-9])", low)) for a in ALIASES[meta["group"]]}
        meta["names_group"] = {a: n for a, n in hits.items() if n}
        meta["overlap_with_d2"] = overlap(text, index, group_of)
        meta["clean_ok"] = len(text) > 1500
        print(f"{rid:32s} {meta['group']:14s} names {sum(hits.values()):3d}  D2 overlap "
              f"{meta['overlap_with_d2']['share_pct']:5.1f}%  {len(text):7d} chars", flush=True)
    path.write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")


def select() -> None:
    """Keep a report if it loaded, names its group, is not mostly in D2 (< 20% of sentences word for word), is not
    a near-copy of a report already kept (> 30% shared sentences), and its group has fewer than 5. Order: the old
    34-report set first, then NEW in list order."""
    from cta.realworld_eval import norm

    record = json.loads((OUT / "sources.json").read_text(encoding="utf-8"))
    order = [k for k, v in record.items() if v.get("from") == "realworld34"] + [n[0] for n in NEW]
    sents = lambda rid: {norm(s) for s in re.split(r"(?<=[.!?])\s+|\n", (OUT / "clean" / f"{rid}.txt")
                                                   .read_text(encoding="utf-8")) if len(norm(s)) >= 40}
    kept, seen, why = [], {}, {}
    for rid in order:
        m = record.get(rid, {})
        if not m.get("ok"):
            why[rid] = "did not load"; continue
        if rid in TRIM:
            why[rid] = "trimmed to 120 (least report text)"; continue
        if m.get("duplicate_of"):
            why[rid] = f"same page as {m['duplicate_of']}"; continue
        if not m.get("clean_ok", True):
            why[rid] = "too short after removing site boilerplate"; continue
        if rid in WRONG_PAGE:
            why[rid] = "wrong page"; continue
        if not m.get("names_group"):
            why[rid] = "does not name the group"; continue
        if m["overlap_with_d2"]["share_pct"] >= MAX_D2_SHARE:
            why[rid] = f"in D2 ({m['overlap_with_d2']['share_pct']}% of sentences)"; continue
        s = sents(rid)
        dup = next((k for k in kept if s and len(s & seen[k]) / len(s) > 0.3), None)
        if dup:
            why[rid] = f"near-copy of {dup}"; continue
        if sum(record[k]["group"] == m["group"] for k in kept) >= MAX_PER_GROUP:
            why[rid] = "group already has 5"; continue
        kept.append(rid); seen[rid] = s
    (OUT / "selected.json").write_text(json.dumps({"kept": kept, "dropped": why}, indent=1, ensure_ascii=False),
                                       encoding="utf-8")
    from collections import Counter
    c = Counter(record[k]["group"] for k in kept)
    print(len(kept), "kept;", sorted(c.items(), key=lambda kv: kv[1]))
    for k, w in why.items():
        if w not in ("did not load", "group already has 5"):
            print(f"  dropped {k}: {w}")


def mask_pattern() -> re.Pattern:
    """All 25 D2 group names, cta.text_fusion's aliases and ALIASES above, as whole words, case ignored."""
    from cta.text_fusion import ALIASES as FUSION_ALIASES

    names = [g for g in ALIASES] + FUSION_ALIASES + [a for v in ALIASES.values() for a in v]
    words = sorted({w.lower() for w in names}, key=len, reverse=True)
    return re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(w) for w in words) + r")(?![\w-])", re.I)


def mask() -> None:
    """Names-blanked copies of the kept reports: clean_masked/<id>.txt (each name replaced by a space)."""
    pat = mask_pattern()
    kept = json.loads((OUT / "selected.json").read_text(encoding="utf-8"))["kept"]
    (OUT / "clean_masked").mkdir(exist_ok=True)
    n = 0
    for rid in kept:
        text = (OUT / "clean" / f"{rid}.txt").read_text(encoding="utf-8")
        masked, k = pat.subn(" ", text)
        n += k
        (OUT / "clean_masked" / f"{rid}.txt").write_text(masked, encoding="utf-8")
    print(f"masked {n} names in {len(kept)} reports", flush=True)


def evaluate(hub: str, only: set[str], masked: bool = False) -> None:
    """Each kept report through the website's own call (hub /api/analyze; TM_IOC_HUNT off, so nothing leaves the
    laptop). Same fields as cta.realworld_eval. Resumable: reports with a results file are skipped."""
    from cta.realworld_eval import stated_techniques

    record = json.loads((OUT / "sources.json").read_text(encoding="utf-8"))
    kept = json.loads((OUT / "selected.json").read_text(encoding="utf-8"))["kept"]
    src, dst = ("clean_masked", "results_masked") if masked else ("clean", "results")
    (OUT / dst).mkdir(exist_ok=True)
    for rid in kept:
        res = OUT / dst / f"{rid}.json"
        if (only and rid not in only) or (not only and res.exists()):
            continue
        meta, text = record[rid], (OUT / src / f"{rid}.txt").read_text(encoding="utf-8")
        t0 = time.perf_counter()
        r = requests.post(f"{hub}/api/analyze", json={"text": text[:200_000]}, timeout=3600)
        r.raise_for_status()
        answer = r.json()
        answer["_seconds"] = round(time.perf_counter() - t0, 1)
        res.write_text(json.dumps(answer), encoding="utf-8")
        ranked = [x["actor"] for x in (answer.get("attribution") or {}).get("ranked", [])]
        rank = ranked.index(meta["group"]) + 1 if meta["group"] in ranked else None
        print(f"{rid:32s} {meta['group']:14s} -> {ranked[:3]} rank {rank} {answer['_seconds']}s", flush=True)
    rows = []
    for rid in kept:
        res = OUT / dst / f"{rid}.json"
        if not res.exists():
            continue
        a, meta = json.loads(res.read_text(encoding="utf-8")), record[rid]
        text = (OUT / src / f"{rid}.txt").read_text(encoding="utf-8")
        ranked = [x["actor"] for x in (a.get("attribution") or {}).get("ranked", [])]
        found = sorted({h["technique_id"] for h in a["ttps"] if not h["technique_id"].startswith("TA")})
        stated = stated_techniques(text)
        rows.append({"id": rid, "group": meta["group"], "publisher": meta["publisher"], "url": meta["url"],
                     "from": meta.get("from"), "chars": len(text), "sentences": len(a["sentences"]),
                     "seconds": a.get("_seconds"), "overlap_with_d2": meta["overlap_with_d2"],
                     "predicted_top5": ranked[:5],
                     "rank_of_true_group": ranked.index(meta["group"]) + 1 if meta["group"] in ranked else None,
                     "techniques_found": found, "techniques_stated_in_report": stated,
                     "stated_and_found": sorted(set(found) & set(stated)), "iocs": len(a["iocs"]),
                     "cskg": {"nodes": len(a["cskg"]["nodes"]), "edges": len(a["cskg"]["edges"])} if a.get("cskg") else None})
    (OUT / ("summary_masked.json" if masked else "summary.json")).write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
    print(len(rows), "scored", flush=True)


if __name__ == "__main__":
    cmd, rest = sys.argv[1], set(sys.argv[2:])
    if cmd in ("evaluate", "evaluate-masked"):
        evaluate("http://127.0.0.1:8080", rest, masked=cmd == "evaluate-masked")
    elif cmd == "mask":
        mask()
    else:
        {"fetch": lambda: fetch(rest), "clean": clean, "check": check, "select": select}[cmd]()
