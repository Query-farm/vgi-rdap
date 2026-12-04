# Third-party notices

This worker derives from Query.Farm's official TypeScript starter, version 1.4.1,
commit `0df9d374915bde9ed9608b9cce1952443a203676`, under the 0BSD license in LICENSE.

The added dependency `ipaddr.js` 2.5.0 is copyright Ivan Poliakov and distributed
under the MIT license. Its complete notice is retained in
[licenses/ipaddr.js.txt](licenses/ipaddr.js.txt). The lockfile records all runtime
and build dependencies; their own notices continue to apply when distributing
compiled artifacts.

RDAP responses are third-party registry data, not licensed by this code's 0BSD
license. Responses can contain notices and terms links; the lookup function
preserves them in raw_json. Test registrations and tutorial traffic are authored
synthetic fixtures.

[Complete locked dependency notices](THIRD_PARTY_LICENSES.txt) are included in release archives and container images.
