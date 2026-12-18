# Product Requirements Document (PRD)
## Fisher Community Market Access & Weather Safety Portal — CoastConnect

**Version:** 1.0 · **Phase:** 1 · **Primary audience:** Small-scale fishers, seafood buyers and portal administrators in India.

### 1. Product vision
Give fishing communities a trusted digital workspace to compare fish-market prices, publish available catch, connect directly with buyers and review marine/weather information before sailing.

### 2. Problem
Fishers may have limited access to transparent price information, depend on intermediaries, struggle to reach buyers and lack timely access to marine-safety information. Weather can change rapidly and data quality varies by source.

### 3. Goals and measurable KPIs
- Registered fishers and buyers
- Active catch listings
- Buyer purchase requests and accepted connections
- Frequency and freshness of market-price updates
- Active users and repeat engagement
- Availability and successful loading of weather data

### 4. Roles and permissions
**Fisher:** register/login, maintain account details, view market prices and weather, publish catch, view and respond to buyer requests.
**Buyer:** register/login, search catch by species/location, view public listing details and send purchase requests.
**Administrator:** review users, monitor listings and requests, add sourced market prices, publish/expire safety notices and view summary metrics.

### 5. Phase 1 functional requirements
1. Account registration and sign-in with hashed passwords and role-based authorization.
2. Fish-price dashboard showing species, market, price/kg, source and observation time.
3. Catch marketplace with species/location filters, quantity, catch date, landing location and optional asking price.
4. Buyer request workflow with requested quantity, message and pending/accepted/declined/completed status.
5. Marine and weather conditions from an external forecast provider, with source and safety disclaimer.
6. Safety alert feed with severity, area, source and validity period.
7. Admin dashboard for member metrics, price updates and alert publishing.

### 6. Non-functional requirements
- Responsive layout for mobile and desktop browsers.
- Password hashing, signed sessions, input validation and role checks.
- PostgreSQL persistence, indexed common queries and health endpoint.
- Rate limiting on authentication endpoints and security headers.
- Never expose database credentials in browser code or source control.
- Graceful error handling when external weather service is unavailable.

### 7. Data model
- users: name, email, password hash, role, phone, location, created timestamp.
- fisher_profiles: user reference, boat details, home harbour, about.
- fish_prices: species, market location, price/kg, unit, source, observed timestamp.
- catch_listings: fisher, species, quantity, optional price, catch date, landing location, description, status.
- buyer_requests: listing, buyer, fisher, quantity, message, status, created timestamp.
- safety_alerts: title, message, severity, area, source, valid-until and created timestamp.

### 8. External integrations and data quality
- Open-Meteo Marine and Forecast APIs provide forecast observations. They are not official sailing clearance.
- Initial fish-price records are explicitly labelled illustrative examples. They must be replaced or supplemented with verified market feeds or admin-entered rates from named markets, with provenance and timestamps.
- Government safety advisories should be linked or ingested from authoritative IMD, INCOIS, port and Coast Guard sources in a later verified integration.

### 9. Out of scope for Phase 1
Online payments/trading, GPS boat tracking, IoT ocean sensors and native mobile apps.

### 10. Acceptance criteria
- Fisher and buyer can register and log in.
- Fisher can publish a catch listing and see it in marketplace.
- Buyer can filter listings and send a request within available quantity.
- Fisher can accept or decline requests.
- Prices display source and update time and can be updated by admin.
- Weather page loads forecast data or displays a safe failure message.
- Admin can publish safety alerts and see platform KPIs.
- Protected routes reject unauthorized roles.
- Deployed service health endpoint reports database connectivity.
- All pages work at common mobile and desktop widths.

### 11. Risks and mitigations
- Changing sea conditions: clearly label forecasts and require users to follow official advisories.
- Market-price accuracy: show source/time and never present illustrative sample data as live.
- Limited connectivity: keep pages lightweight and avoid unnecessary dependencies.
- Data privacy: minimize personal data, keep credentials server-side and use HTTPS deployment.

### 12. Phase 2 opportunities
Mobile app, government advisory integration, fishing-zone guidance, online trading/payment, real-time ocean sensors and offline/low-bandwidth support.
