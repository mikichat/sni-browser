//! 사이트별 연결 경로(직접·VPN·자동) 표. UI가 사용자 지정을 넣고, 프록시가 연결마다 경로를 묻고, 직접 연결 실패를 배운다.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

/// 사이트 하나에 대한 사용자 지정. `sites.json`의 `route` 값과 같다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteRoute {
    /// 범위 설정을 따른다(기본).
    Auto,
    Direct,
    Vpn,
}

impl SiteRoute {
    pub fn as_str(self) -> &'static str {
        match self {
            SiteRoute::Auto => "auto",
            SiteRoute::Direct => "direct",
            SiteRoute::Vpn => "vpn",
        }
    }

    pub fn parse(s: &str) -> Option<SiteRoute> {
        match s {
            "auto" => Some(SiteRoute::Auto),
            "direct" => Some(SiteRoute::Direct),
            "vpn" => Some(SiteRoute::Vpn),
            _ => None,
        }
    }
}

/// VPN 모드가 켜져 있을 때 어떤 연결을 VPN으로 보낼지. `settings.json`의 `vpn_scope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnScope {
    /// 직접 먼저, 막힌 사이트만 VPN(배운 사이트와 사용자가 VPN으로 지정한 사이트).
    Auto,
    /// 모든 연결을 VPN으로. 직접 연결로 새지 않는다(사용자가 직접으로 지정한 사이트만 예외).
    All,
}

impl VpnScope {
    pub fn as_str(self) -> &'static str {
        match self {
            VpnScope::Auto => "auto",
            VpnScope::All => "all",
        }
    }

    pub fn parse(s: &str) -> Option<VpnScope> {
        match s {
            "auto" => Some(VpnScope::Auto),
            "all" => Some(VpnScope::All),
            _ => None,
        }
    }
}

/// 연결 하나에 대한 프록시의 결정.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// 직접 연결만. 실패해도 VPN으로 넘기지 않는다.
    Direct,
    /// VPN 출구만. 실패해도 직접으로 넘기지 않는다.
    Vpn,
    /// 직접 연결을 먼저 하고, 모든 우회 전략이 실패하면 같은 연결 안에서 VPN으로 넘긴다.
    DirectThenVpn,
}

/// UI와 프록시가 `Arc`로 함께 드는 경로 표. 키는 등록 도메인(`dns::registrable_domain`)이다.
pub struct RouteTable {
    scope: AtomicU8,
    overrides: Mutex<HashMap<String, SiteRoute>>,
    // R24 route 워커: 배운 사이트(직접 실패 → VPN 성공) 기억, 파일 저장, 만료를 여기에 더한다.
}

impl RouteTable {
    pub fn new(scope: VpnScope) -> Self {
        RouteTable {
            scope: AtomicU8::new(scope as u8),
            overrides: Mutex::new(HashMap::new()),
        }
    }

    pub fn scope(&self) -> VpnScope {
        if self.scope.load(Ordering::Relaxed) == VpnScope::All as u8 {
            VpnScope::All
        } else {
            VpnScope::Auto
        }
    }

    pub fn set_scope(&self, scope: VpnScope) {
        self.scope.store(scope as u8, Ordering::Relaxed);
    }

    /// 사용자 지정을 바꾼다. `Auto`면 지정을 지운다. `domain`은 등록 도메인이어야 한다.
    pub fn set_override(&self, domain: &str, route: SiteRoute) {
        let mut map = self.overrides.lock().unwrap_or_else(|e| e.into_inner());
        if route == SiteRoute::Auto {
            map.remove(domain);
        } else {
            map.insert(domain.to_owned(), route);
        }
    }

    /// 등록 도메인의 사용자 지정. 없으면 `Auto`.
    pub fn override_for(&self, domain: &str) -> SiteRoute {
        let map = self.overrides.lock().unwrap_or_else(|e| e.into_inner());
        map.get(domain).copied().unwrap_or(SiteRoute::Auto)
    }

    /// VPN 모드가 켜져 있을 때 `host`로 가는 연결의 경로. VPN 모드가 꺼져 있으면 프록시는 이 함수를 부르지 않고 직접 연결한다.
    pub fn decide(&self, host: &str) -> Decision {
        let domain = crate::dns::registrable_domain(host);
        match self.override_for(&domain) {
            SiteRoute::Direct => Decision::Direct,
            SiteRoute::Vpn => Decision::Vpn,
            SiteRoute::Auto => match self.scope() {
                VpnScope::All => Decision::Vpn,
                // R24 route 워커: 배운 사이트면 Decision::Vpn.
                VpnScope::Auto => Decision::DirectThenVpn,
            },
        }
    }
}
