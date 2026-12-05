import java.io.File;
import java.security.KeyStore.PasswordProtection;
import java.util.Date;
import java.util.List;

import eu.europa.esig.dss.asic.cades.ASiCWithCAdESSignatureParameters;
import eu.europa.esig.dss.asic.cades.signature.ASiCWithCAdESService;
import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cades.signature.CAdESService;
import eu.europa.esig.dss.enumerations.ASiCContainerType;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.service.crl.OnlineCRLSource;
import eu.europa.esig.dss.service.ocsp.OnlineOCSPSource;
import eu.europa.esig.dss.service.tsp.OnlineTSPSource;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;

/**
 * A small command-line driver over the EU DSS release libraries, used only as a black-box oracle by the interop tests.
 * It calls DSS's documented public API and prints one line per result; nothing here reads DSS internals.
 *
 * <pre>
 * validate --in FILE --anchor ROOT.cer[,ROOT2.cer] [--content FILE] [--time 2025-06-01T00:00:00Z] [--crl A.crl,B.crl | --offline]
 *          [--etsi OUT.xml] [--simple OUT.xml]     (any format DSS recognises: CAdES, XAdES, PAdES, ASiC)
 * sign|extend with --xades: XAdES (enveloped|enveloping|detached by --packaging) instead of CAdES; levels B|T|LT|LTA as below
 * validate --tl TL.xml[,TL2.xml] --tl-signer SIGNER.cer: trust the services of the given Trusted Lists (granted status) beside --anchor
 * sign     --in FILE --out FILE --p12 FILE --pass PW --level B|T|LT|LTA --anchor ROOT.cer --tsa URL
 *          [--detached] [--asic S|E]   (with --xades and --asic: ASiC with XAdES signatures)
 * extend   --in FILE --out FILE --level T|LT|LTA --anchor ROOT.cer --tsa URL [--content FILE] [--asic S|E]
 * </pre>
 */
public final class DssDriver {
    private DssDriver() {
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("java.awt.headless", "true"); // PDF rendering must not look for a display
        java.util.Map<String, String> a = new java.util.HashMap<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("--")) {
                boolean flag = i + 1 >= args.length || args[i + 1].startsWith("--");
                a.put(args[i].substring(2), flag ? "true" : args[++i]);
            }
        }

        switch (args[0]) {
            case "validate" -> validate(a);
            case "sign" -> { if (a.containsKey("xades") && a.containsKey("asic")) { signAsicXades(a); } else if (a.containsKey("xades")) { signXades(a); } else { sign(a); } }
            case "extend" -> { if (a.containsKey("xades") && a.containsKey("asic")) { extendAsicXades(a); } else if (a.containsKey("xades")) { extendXades(a); } else { extend(a); } }
            default -> throw new IllegalArgumentException(args[0]);
        }
    }

    private static CommonCertificateVerifier verifier(java.util.Map<String, String> a) {
        CommonCertificateVerifier cv = new CommonCertificateVerifier();
        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        for (String anchor : a.get("anchor").split(",")) {
            trusted.addCertificate(DSSUtils.loadCertificate(new File(anchor)));
        }

        if (a.containsKey("tl")) {
            // Trusted Lists given as files: loaded once through DSS's validation job, so qualification checks use the lists' own status history.
            eu.europa.esig.dss.spi.tsl.TrustedListsCertificateSource tlcs = new eu.europa.esig.dss.spi.tsl.TrustedListsCertificateSource();
            eu.europa.esig.dss.tsl.job.TLValidationJob job = new eu.europa.esig.dss.tsl.job.TLValidationJob();
            job.setTrustedListCertificateSource(tlcs);
            eu.europa.esig.dss.tsl.source.TLSource[] sources = java.util.Arrays.stream(a.get("tl").split(",")).map(f -> {
                eu.europa.esig.dss.tsl.source.TLSource t = new eu.europa.esig.dss.tsl.source.TLSource();
                t.setUrl(new File(f).toURI().toString());
                t.setCertificateSource(new CommonTrustedCertificateSource());
                if (a.containsKey("tl-signer")) {
                    t.getCertificateSource().addCertificate(DSSUtils.loadCertificate(new File(a.get("tl-signer"))));
                }

                return t;
            }).toArray(eu.europa.esig.dss.tsl.source.TLSource[]::new);
            job.setTrustedListSources(sources);
            job.setOnlineDataLoader(new eu.europa.esig.dss.service.http.commons.FileCacheDataLoader(new eu.europa.esig.dss.service.http.commons.CommonsDataLoader()));
            job.onlineRefresh();
            cv.setTrustedCertSources(trusted, tlcs);
        } else {
            cv.setTrustedCertSources(trusted);
        }

        if (a.containsKey("crl")) {
            // offline: only the CRLs the caller names, no fetching (validate --crl A.crl,B.crl)
            eu.europa.esig.dss.spi.x509.revocation.crl.ExternalResourcesCRLSource crls = new eu.europa.esig.dss.spi.x509.revocation.crl.ExternalResourcesCRLSource(
                java.util.Arrays.stream(a.get("crl").split(",")).map(f -> {
                    try {
                        return (java.io.InputStream) new java.io.FileInputStream(f);
                    } catch (java.io.IOException e) {
                        throw new IllegalStateException(e);
                    }
                }).toArray(java.io.InputStream[]::new));
            cv.setCrlSource(crls);
        } else if (!a.containsKey("offline")) {
            cv.setCrlSource(new OnlineCRLSource());
            cv.setOcspSource(new OnlineOCSPSource());
        }

        return cv;
    }

    private static SignatureLevel level(String l, boolean asic) {
        String p = asic ? "CAdES_BASELINE_" : "CAdES_BASELINE_";
        return switch (l) {
            case "B" -> SignatureLevel.CAdES_BASELINE_B;
            case "T" -> SignatureLevel.CAdES_BASELINE_T;
            case "LT" -> SignatureLevel.CAdES_BASELINE_LT;
            case "LTA" -> SignatureLevel.CAdES_BASELINE_LTA;
            default -> throw new IllegalArgumentException(p + l);
        };
    }

    private static void validate(java.util.Map<String, String> a) {
        DSSDocument doc = new FileDocument(a.get("in"));
        SignedDocumentValidator v = SignedDocumentValidator.fromDocument(doc);
        v.setCertificateVerifier(verifier(a));
        if (a.containsKey("content")) {
            v.setDetachedContents(List.of(new FileDocument(a.get("content"))));
        }

        if (a.containsKey("time")) {
            v.setValidationTime(Date.from(java.time.Instant.parse(a.get("time"))));
        }

        Reports r = v.validateDocument();
        SimpleReport s = r.getSimpleReport();
        try {
            if (a.containsKey("etsi")) {
                java.nio.file.Files.writeString(java.nio.file.Path.of(a.get("etsi")), r.getXmlValidationReport());
            }

            if (a.containsKey("simple")) {
                java.nio.file.Files.writeString(java.nio.file.Path.of(a.get("simple")), r.getXmlSimpleReport());
            }
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }

        for (String id : s.getSignatureIdList()) {
            System.out.println("signature format=" + s.getSignatureFormat(id) + " indication=" + s.getIndication(id)
                + " sub=" + s.getSubIndication(id) + " errors=" + s.getAdESValidationErrors(id).size()
                + " timestamps=" + s.getSignatureTimestamps(id).size());
            s.getAdESValidationErrors(id).forEach(m -> System.out.println("  error: " + m.getValue()));
            s.getAdESValidationWarnings(id).forEach(m -> System.out.println("  warning: " + m.getValue()));
        }

        System.out.println("signatures=" + s.getSignaturesCount() + " valid=" + s.getValidSignaturesCount());
    }

    private static void sign(java.util.Map<String, String> a) throws Exception {
        DSSDocument doc = new FileDocument(a.get("in"));
        SignatureLevel level = level(a.get("level"), a.containsKey("asic"));
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(a.get("p12"), new PasswordProtection(a.get("pass").toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            CommonCertificateVerifier cv = verifier(a);
            OnlineTSPSource tsp = a.containsKey("tsa") ? new OnlineTSPSource(a.get("tsa")) : null;
            DSSDocument out;
            if (a.containsKey("asic")) {
                ASiCWithCAdESSignatureParameters p = new ASiCWithCAdESSignatureParameters();
                p.setSignatureLevel(level);
                p.aSiC().setContainerType("S".equals(a.get("asic")) ? ASiCContainerType.ASiC_S : ASiCContainerType.ASiC_E);
                p.setSigningCertificate(key.getCertificate());
                p.setCertificateChain(key.getCertificateChain());
                p.setDigestAlgorithm(DigestAlgorithm.SHA256);
                ASiCWithCAdESService svc = new ASiCWithCAdESService(cv);
                svc.setTspSource(tsp);
                ToBeSigned d = svc.getDataToSign(List.of(doc), p);
                SignatureValue sv = token.sign(d, DigestAlgorithm.SHA256, key);
                out = svc.signDocument(List.of(doc), p, sv);
            } else {
                CAdESSignatureParameters p = new CAdESSignatureParameters();
                p.setSignatureLevel(level);
                p.setSignaturePackaging(a.containsKey("detached") ? SignaturePackaging.DETACHED : SignaturePackaging.ENVELOPING);
                p.setSigningCertificate(key.getCertificate());
                p.setCertificateChain(key.getCertificateChain());
                p.setDigestAlgorithm(DigestAlgorithm.SHA256);
                CAdESService svc = new CAdESService(cv);
                svc.setTspSource(tsp);
                ToBeSigned d = svc.getDataToSign(doc, p);
                SignatureValue sv = token.sign(d, DigestAlgorithm.SHA256, key);
                out = svc.signDocument(doc, p, sv);
            }

            out.save(a.get("out"));
            System.out.println("signed " + a.get("level") + " -> " + a.get("out"));
        }
    }

    private static SignatureLevel xadesLevel(String l) {
        return switch (l) {
            case "B" -> SignatureLevel.XAdES_BASELINE_B;
            case "T" -> SignatureLevel.XAdES_BASELINE_T;
            case "LT" -> SignatureLevel.XAdES_BASELINE_LT;
            case "LTA" -> SignatureLevel.XAdES_BASELINE_LTA;
            default -> throw new IllegalArgumentException("XAdES " + l);
        };
    }

    private static void signAsicXades(java.util.Map<String, String> a) throws Exception {
        DSSDocument doc = new FileDocument(a.get("in"));
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(a.get("p12"), new PasswordProtection(a.get("pass").toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            eu.europa.esig.dss.asic.xades.ASiCWithXAdESSignatureParameters p = new eu.europa.esig.dss.asic.xades.ASiCWithXAdESSignatureParameters();
            p.setSignatureLevel(xadesLevel(a.get("level")));
            p.aSiC().setContainerType("S".equals(a.get("asic")) ? ASiCContainerType.ASiC_S : ASiCContainerType.ASiC_E);
            p.setSigningCertificate(key.getCertificate());
            p.setCertificateChain(key.getCertificateChain());
            p.setDigestAlgorithm(DigestAlgorithm.SHA256);
            eu.europa.esig.dss.asic.xades.signature.ASiCWithXAdESService svc = new eu.europa.esig.dss.asic.xades.signature.ASiCWithXAdESService(verifier(a));
            if (a.containsKey("tsa")) {
                svc.setTspSource(new OnlineTSPSource(a.get("tsa")));
            }

            ToBeSigned d = svc.getDataToSign(List.of(doc), p);
            SignatureValue sv = token.sign(d, DigestAlgorithm.SHA256, key);
            svc.signDocument(List.of(doc), p, sv).save(a.get("out"));
            System.out.println("signed ASiC-" + a.get("asic") + " XAdES " + a.get("level") + " -> " + a.get("out"));
        }
    }

    private static void extendAsicXades(java.util.Map<String, String> a) throws Exception {
        DSSDocument doc = new FileDocument(a.get("in"));
        eu.europa.esig.dss.asic.xades.ASiCWithXAdESSignatureParameters p = new eu.europa.esig.dss.asic.xades.ASiCWithXAdESSignatureParameters();
        p.setSignatureLevel(xadesLevel(a.get("level")));
        p.aSiC().setContainerType("S".equals(a.get("asic")) ? ASiCContainerType.ASiC_S : ASiCContainerType.ASiC_E);
        eu.europa.esig.dss.asic.xades.signature.ASiCWithXAdESService svc = new eu.europa.esig.dss.asic.xades.signature.ASiCWithXAdESService(verifier(a));
        svc.setTspSource(new OnlineTSPSource(a.get("tsa")));
        svc.extendDocument(doc, p).save(a.get("out"));
        System.out.println("extended ASiC-" + a.get("asic") + " XAdES " + a.get("level") + " -> " + a.get("out"));
    }

    private static void signXades(java.util.Map<String, String> a) throws Exception {
        DSSDocument doc = new FileDocument(a.get("in"));
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(a.get("p12"), new PasswordProtection(a.get("pass").toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            eu.europa.esig.dss.xades.XAdESSignatureParameters p = new eu.europa.esig.dss.xades.XAdESSignatureParameters();
            p.setSignatureLevel(xadesLevel(a.get("level")));
            p.setSignaturePackaging(switch (a.getOrDefault("packaging", "enveloped")) {
                case "enveloping" -> SignaturePackaging.ENVELOPING;
                case "detached" -> SignaturePackaging.DETACHED;
                default -> SignaturePackaging.ENVELOPED;
            });
            p.setSigningCertificate(key.getCertificate());
            p.setCertificateChain(key.getCertificateChain());
            p.setDigestAlgorithm(DigestAlgorithm.SHA256);
            eu.europa.esig.dss.xades.signature.XAdESService svc = new eu.europa.esig.dss.xades.signature.XAdESService(verifier(a));
            if (a.containsKey("tsa")) {
                svc.setTspSource(new OnlineTSPSource(a.get("tsa")));
            }

            ToBeSigned d = svc.getDataToSign(doc, p);
            SignatureValue sv = token.sign(d, DigestAlgorithm.SHA256, key);
            svc.signDocument(doc, p, sv).save(a.get("out"));
            System.out.println("signed XAdES " + a.get("level") + " -> " + a.get("out"));
        }
    }

    private static void extendXades(java.util.Map<String, String> a) throws Exception {
        DSSDocument doc = new FileDocument(a.get("in"));
        eu.europa.esig.dss.xades.XAdESSignatureParameters p = new eu.europa.esig.dss.xades.XAdESSignatureParameters();
        p.setSignatureLevel(xadesLevel(a.get("level")));
        if (a.containsKey("content")) {
            p.setDetachedContents(List.of(new FileDocument(a.get("content"))));
        }

        eu.europa.esig.dss.xades.signature.XAdESService svc = new eu.europa.esig.dss.xades.signature.XAdESService(verifier(a));
        svc.setTspSource(new OnlineTSPSource(a.get("tsa")));
        svc.extendDocument(doc, p).save(a.get("out"));
        System.out.println("extended XAdES " + a.get("level") + " -> " + a.get("out"));
    }

    private static void extend(java.util.Map<String, String> a) throws Exception {
        DSSDocument doc = new FileDocument(a.get("in"));
        SignatureLevel level = level(a.get("level"), a.containsKey("asic"));
        CommonCertificateVerifier cv = verifier(a);
        OnlineTSPSource tsp = new OnlineTSPSource(a.get("tsa"));
        DSSDocument out;
        if (a.containsKey("asic")) {
            ASiCWithCAdESSignatureParameters p = new ASiCWithCAdESSignatureParameters();
            p.setSignatureLevel(level);
            p.aSiC().setContainerType("S".equals(a.get("asic")) ? ASiCContainerType.ASiC_S : ASiCContainerType.ASiC_E);
            ASiCWithCAdESService svc = new ASiCWithCAdESService(cv);
            svc.setTspSource(tsp);
            out = svc.extendDocument(doc, p);
        } else {
            CAdESSignatureParameters p = new CAdESSignatureParameters();
            p.setSignatureLevel(level);
            if (a.containsKey("content")) {
                p.setDetachedContents(List.of(new FileDocument(a.get("content"))));
            }

            CAdESService svc = new CAdESService(cv);
            svc.setTspSource(tsp);
            out = svc.extendDocument(doc, p);
        }

        out.save(a.get("out"));
        System.out.println("extended " + a.get("level") + " -> " + a.get("out"));
    }
}
