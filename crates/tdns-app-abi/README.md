# tdns-app-abi

The stable C ABI between TechnitiumDNSRust and dynamically loaded DNS app
plugins (`cdylib` shared libraries).

This crate is deliberately dependency-free and `no_std` (it uses `alloc` for
the ergonomic plugin layer). The host and the plugin share only plain
`#[repr(C)]` types, integers, pointers and function pointers.

## Entry point

A plugin exports one symbol:

```c
const TdnsAppList *tdns_app_entry_v1(void);
```

The symbol name encodes the ABI major version. The returned table carries its
own `struct_size`, `abi_major`, `abi_minor`, a count and a pointer to an array
of `TdnsApp` descriptors. Each descriptor has a size, version, capability
bits, metadata strings and optional function pointers.

The host validates a plugin before using it:

- the major version must match exactly and the plugin's minor version must be
  lower than or equal to the host's;
- every `struct_size` must cover the fields the host reads;
- the descriptor count is capped;
- every length is bounded and every pointer is checked for null before it is
  dereferenced;
- a set capability bit requires the matching function pointer. Extra
  non-null pointers without the bit are ignored.

## Ownership and memory rules

These rules are part of the ABI contract, not suggestions:

1. **The host never frees plugin memory. The plugin never frees host
   memory.** Strings and buffers stay owned by whoever created them.
2. **No pointer is retained past a call.** Everything passed through the ABI
   is valid only for the duration of the call that carries it. (The
   `TdnsHostApi` table is the one exception: it stays valid for the plugin's
   whole lifetime, but plugins must still not free it.)
3. **The host treats every length and pointer from a plugin as hostile.** A
   plugin can lie about lengths, return dangling pointers or overrun its
   declared response length; the host bounds-checks all of it and discards
   invalid replies (the query then gets a SERVFAIL, never a crash).
4. **The plugin treats host input as trusted-but-checked.** The host is the
   authority, but the plugin shims in this crate still validate sizes and
   versions before reading.
5. Libraries are never unloaded: a plugin's static data and function pointers
   stay valid for the process lifetime, even across app reloads.

## Writing a plugin

```rust
use tdns_app_abi::plugin::{App, AppRecord, AppReply, AppRequest};

struct WildIp {
    default_ip: Option<core::net::IpAddr>,
}

impl App for WildIp {
    const NAME: &'static str = "Wild IP";
    const CLASS_PATH: &'static str = "WildIp.App";

    fn new(_config: &str) -> Result<Self, String> {
        Ok(Self { default_ip: None })
    }

    fn process_app_record(&self, request: &AppRequest) -> Option<AppReply> {
        let ip = request.app_data.trim().parse().ok().or(self.default_ip)?;
        let mut reply = AppReply::authoritative();
        reply.answers.push(tdns_app_abi::plugin::address_record(
            &request.qname, 60, ip,
        ));
        Some(reply)
    }
}

tdns_app_abi::export_app!(WildIp);
```

The generated shims are `extern "C"` and contain all the `unsafe`; plugin code
is safe Rust. Plugin instances must be `Send + Sync`: the host calls them from
many query tasks concurrently.

## Reply encoding

A plugin writes its reply into the host-provided response buffer:

```text
u16 rcode | u8 flags | u8 reserved | u16 answer_count | u16 authority_count |
u16 additional_count | records...

record = u8 name_len | name (presentation, ASCII) | u16 type | u32 ttl |
         u16 rdata_len | rdata (wire format)
```

The plugin reports the number of bytes written in `TdnsRequest.response.len`.
The host re-checks that length against the buffer capacity, decodes every
record with hickory's hardened RDATA decoder and rejects the whole reply on
any inconsistency.
