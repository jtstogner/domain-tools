use serde::Deserialize;

use super::db::AnalyticsDb;

const COUNTRY_CENTROIDS: &[(&str, (f64, f64))] = &[
    ("US", (39.8283, -98.5795)),
    ("CA", (56.1304, -106.3468)),
    ("MX", (23.6345, -102.5528)),
    ("BR", (-14.2350, -51.9253)),
    ("AR", (-38.4161, -63.6167)),
    ("CO", (4.5709, -74.2973)),
    ("CL", (-35.6751, -71.5430)),
    ("PE", (-9.1900, -75.0152)),
    ("GB", (54.7024, -3.2766)),
    ("IE", (53.4129, -8.2439)),
    ("FR", (46.2276, 2.2137)),
    ("DE", (51.1657, 10.4515)),
    ("ES", (40.4637, -3.7492)),
    ("IT", (41.8719, 12.5674)),
    ("NL", (52.1326, 5.2913)),
    ("BE", (50.5039, 4.4699)),
    ("CH", (46.8182, 8.2275)),
    ("AT", (47.5162, 14.5501)),
    ("SE", (60.1282, 18.6435)),
    ("NO", (60.4720, 8.4689)),
    ("DK", (56.2639, 9.5018)),
    ("FI", (61.9241, 25.7482)),
    ("PL", (51.9194, 19.1451)),
    ("PT", (39.3999, -8.2245)),
    ("CZ", (49.8175, 15.4730)),
    ("RO", (45.9432, 24.9668)),
    ("GR", (39.0742, 21.8243)),
    ("TR", (38.9637, 35.2433)),
    ("UA", (48.3794, 31.1656)),
    ("IL", (31.0461, 34.8516)),
    ("AE", (23.4241, 53.8478)),
    ("SA", (23.8859, 45.0792)),
    ("ZA", (-30.5595, 22.9375)),
    ("NG", (9.0820, 8.6753)),
    ("EG", (26.8206, 30.8025)),
    ("KE", (-0.0236, 37.9062)),
    ("IN", (20.5937, 78.9629)),
    ("PK", (30.3753, 69.3451)),
    ("CN", (35.8617, 104.1954)),
    ("JP", (36.2048, 138.2529)),
    ("KR", (35.9078, 127.7669)),
    ("TW", (23.6978, 120.9605)),
    ("SG", (1.3521, 103.8198)),
    ("MY", (4.2105, 101.9758)),
    ("TH", (15.8700, 100.9925)),
    ("VN", (14.0583, 108.2772)),
    ("ID", (-0.7893, 113.9213)),
    ("PH", (12.8797, 121.7740)),
    ("AU", (-25.2744, 133.7751)),
    ("NZ", (-40.9006, 174.8860)),
];

const KNOWN_CITIES: &[(&str, (f64, f64))] = &[
    ("chicago|US", (41.8781, -87.6298)),
    ("fox lake|US", (42.3967, -88.1837)),
    ("new york|US", (40.7128, -74.0060)),
    ("los angeles|US", (34.0522, -118.2437)),
    ("san francisco|US", (37.7749, -122.4194)),
    ("seattle|US", (47.6062, -122.3321)),
    ("austin|US", (30.2672, -97.7431)),
    ("dallas|US", (32.7767, -96.7970)),
    ("houston|US", (29.7604, -95.3698)),
    ("miami|US", (25.7617, -80.1918)),
    ("atlanta|US", (33.7490, -84.3880)),
    ("boston|US", (42.3601, -71.0589)),
    ("denver|US", (39.7392, -104.9903)),
    ("phoenix|US", (33.4484, -112.0740)),
    ("washington|US", (38.9072, -77.0369)),
    ("philadelphia|US", (39.9526, -75.1652)),
    ("minneapolis|US", (44.9778, -93.2650)),
    ("detroit|US", (42.3314, -83.0458)),
    ("milwaukee|US", (43.0389, -87.9065)),
    ("madison|US", (43.0731, -89.4012)),
    ("st. louis|US", (38.6270, -90.1994)),
    ("toronto|CA", (43.6532, -79.3832)),
    ("vancouver|CA", (49.2827, -123.1207)),
    ("montreal|CA", (45.5017, -73.5673)),
    ("london|GB", (51.5074, -0.1278)),
    ("manchester|GB", (53.4808, -2.2426)),
    ("dublin|IE", (53.3498, -6.2603)),
    ("paris|FR", (48.8566, 2.3522)),
    ("berlin|DE", (52.5200, 13.4050)),
    ("frankfurt|DE", (50.1109, 8.6821)),
    ("munich|DE", (48.1351, 11.5820)),
    ("amsterdam|NL", (52.3676, 4.9041)),
    ("madrid|ES", (40.4168, -3.7038)),
    ("barcelona|ES", (41.3874, 2.1686)),
    ("rome|IT", (41.9028, 12.4964)),
    ("milan|IT", (45.4642, 9.1900)),
    ("zurich|CH", (47.3769, 8.5417)),
    ("stockholm|SE", (59.3293, 18.0686)),
    ("warsaw|PL", (52.2297, 21.0122)),
    ("sao paulo|BR", (-23.5505, -46.6333)),
    ("mexico city|MX", (19.4326, -99.1332)),
    ("tokyo|JP", (35.6762, 139.6503)),
    ("seoul|KR", (37.5665, 126.9780)),
    ("singapore|SG", (1.3521, 103.8198)),
    ("sydney|AU", (-33.8688, 151.2093)),
    ("melbourne|AU", (-37.8136, 144.9631)),
    ("mumbai|IN", (19.0760, 72.8777)),
    ("bengaluru|IN", (12.9716, 77.5946)),
    ("delhi|IN", (28.6139, 77.2090)),
    ("hyderabad|IN", (17.3850, 78.4867)),
];

#[derive(Debug, Deserialize)]
struct NominatimResult {
    lat: String,
    lon: String,
}

fn lookup_static_city(key: &str) -> Option<(f64, f64)> {
    KNOWN_CITIES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, coords)| *coords)
}

fn lookup_country_centroid(cid: &str) -> Option<(f64, f64)> {
    COUNTRY_CENTROIDS
        .iter()
        .find(|(k, _)| *k == cid)
        .map(|(_, coords)| *coords)
}

fn url_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            b' ' => out.push_str("%20"),
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

/// Resolve (city, country, country_id) into (latitude, longitude) using offline lookup,
/// SQLite geo_cache, Nominatim fallback, and country centroids.
pub async fn resolve_coordinates(
    http: &reqwest::Client,
    db: &AnalyticsDb,
    city: &str,
    country: &str,
    country_id: &str,
) -> (f64, f64) {
    let cid = country_id.trim().to_uppercase();
    let trimmed_city = city.trim();
    let lower_city = trimmed_city.to_lowercase();
    let clean_city = if lower_city.is_empty() || lower_city == "(not set)" || lower_city == "not set"
    {
        ""
    } else {
        trimmed_city
    };

    if !clean_city.is_empty() {
        let key = format!("{lower_city}|{cid}");
        if let Some(coords) = lookup_static_city(&key) {
            return coords;
        }
        if let Ok(Some(coords)) = db.get_geo_cache(&key) {
            return coords;
        }

        let country_part = if !country.trim().is_empty() {
            country.trim()
        } else {
            cid.as_str()
        };
        let query_str = format!("{clean_city}, {country_part}");
        let mut url = format!(
            "https://nominatim.openstreetmap.org/search?q={}&format=json&limit=1",
            url_encode_component(&query_str)
        );
        let cid_lower = cid.to_lowercase();
        if cid_lower.len() == 2 {
            url.push_str(&format!("&countrycodes={cid_lower}"));
        }

        if let Ok(resp) = http
            .get(&url)
            .header("User-Agent", "domain-tools-analytics/0.5")
            .timeout(std::time::Duration::from_secs(3))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(body) = resp.text().await {
                    if let Ok(results) = serde_json::from_str::<Vec<NominatimResult>>(&body) {
                        if let Some(first) = results.first() {
                            if let (Ok(lat), Ok(lon)) =
                                (first.lat.parse::<f64>(), first.lon.parse::<f64>())
                            {
                                let _ = db.set_geo_cache(&key, lat, lon);
                                return (lat, lon);
                            }
                        }
                    }
                }
            }
        }
    }

    lookup_country_centroid(&cid).unwrap_or((39.8283, -98.5795))
}
