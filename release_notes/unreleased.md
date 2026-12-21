**Unreleased**
* Migrated AlienVault OTX to Splunk SOAR SDK 10. Existing action IDs, asset API key, and reputation and pulse summary fields are preserved. The app now requires Splunk SOAR 7.0.0 or later and uses Python 3.13 or 3.15.
* Added **make request** for authenticated calls to additional OTX endpoints, such as pulse search and subscriptions.
* The generated manifest now exposes individual values from the OTX `sections`, `pulse_info.references`, and pulse `malware_families` arrays using a trailing `.*`. Existing playbooks can still read the array at its original runtime path. The IP reputation `reputation` field is declared numeric to match the OTX response. Saved widgets use the SDK view renderer and its default dimensions.
* Where present, reputation pulse `references`, `tags`, `industries`, and `targeted_countries` now advertise array elements under `action_result.data.*.pulse_info.pulses.*` with a trailing `.*`. The vendor arrays keep their original runtime paths.
