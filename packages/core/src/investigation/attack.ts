/**
 * Bundled MITRE ATT&CK (Enterprise) technique ids that AI investigations may cite. Sub-techniques (T1234.001) are
 * accepted when their parent is listed. This is a curated subset covering cloud, identity, SaaS and network activity;
 * citing an id outside it fails validation (the agent is told to omit techniques it cannot map with confidence).
 */
export const ATTACK_TECHNIQUES: ReadonlySet<string> = new Set([
  // Reconnaissance / resource development
  "T1589", "T1590", "T1591", "T1592", "T1593", "T1594", "T1595", "T1596", "T1597", "T1598",
  "T1583", "T1584", "T1585", "T1586", "T1587", "T1588", "T1608", "T1650",
  // Initial access / execution
  "T1078", "T1133", "T1189", "T1190", "T1195", "T1199", "T1566", "T1059", "T1203", "T1204", "T1053", "T1609", "T1610", "T1648", "T1651",
  // Persistence / privilege escalation / defense evasion
  "T1098", "T1136", "T1505", "T1525", "T1543", "T1546", "T1547", "T1556", "T1574", "T1548", "T1068", "T1484", "T1611", "T1134",
  "T1562", "T1070", "T1036", "T1027", "T1550", "T1564", "T1578", "T1535", "T1222", "T1606", "T1211", "T1140", "T1497",
  // Credential access
  "T1110", "T1555", "T1552", "T1528", "T1539", "T1621", "T1649", "T1557", "T1040", "T1003", "T1056", "T1111", "T1212", "T1558",
  // Discovery
  "T1087", "T1069", "T1526", "T1580", "T1538", "T1619", "T1046", "T1082", "T1083", "T1018", "T1057", "T1201", "T1135", "T1033", "T1007", "T1049", "T1016", "T1518", "T1613", "T1654",
  // Lateral movement / collection
  "T1021", "T1210", "T1534", "T1570", "T1563", "T1072", "T1530", "T1213", "T1005", "T1039", "T1074", "T1114", "T1119", "T1560", "T1602",
  // Command and control / exfiltration / impact
  "T1071", "T1090", "T1105", "T1572", "T1102", "T1573", "T1095", "T1571", "T1219", "T1568", "T1048", "T1041", "T1567", "T1537", "T1020", "T1030",
  "T1485", "T1486", "T1490", "T1496", "T1498", "T1499", "T1529", "T1531", "T1561", "T1565", "T1489", "T1491", "T1657",
]);

export const ATTACK_ID_RE = /^T\d{4}(\.\d{3})?$/;
export const isKnownTechnique = (id: string) => ATTACK_ID_RE.test(id) && ATTACK_TECHNIQUES.has(id.slice(0, 5));
