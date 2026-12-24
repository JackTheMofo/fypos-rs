//! Authenticode signature verification and publisher signer extraction via Win32 APIs.
//!
//! Uses `WinVerifyTrust` (offline / cache-only revocation checks to stay fast and safe in
//! hot ETW paths) together with `CryptQueryObject` to extract the signer's simple display name.

use std::path::Path;

/// Result of inspecting a binary's Authenticode signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    /// True iff `WinVerifyTrust` returned `ERROR_SUCCESS` (0).
    pub is_valid: bool,
    /// Signer publisher simple display name extracted from the embedded PKCS#7 signature.
    pub signer: Option<String>,
    /// Raw status returned by `WinVerifyTrust` (`0` = valid).
    pub verify_status: i32,
}

impl SignatureInfo {
    pub fn unsigned(status: i32) -> Self {
        Self {
            is_valid: false,
            signer: None,
            verify_status: status,
        }
    }
}

/// Verify an executable's Authenticode signature and extract its publisher signer name.
///
/// Only treat `signer` as trusted when `is_valid == true`.
#[cfg(windows)]
pub fn verify_authenticode(path: &Path) -> SignatureInfo {
    if !path.exists() {
        return SignatureInfo::unsigned(-1);
    }

    let wide_path: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let verify_status = win_verify_trust(&wide_path);
    let is_valid = verify_status == 0;
    let signer = extract_signer_name(&wide_path);

    SignatureInfo {
        is_valid,
        signer,
        verify_status,
    }
}

#[cfg(not(windows))]
pub fn verify_authenticode(_path: &Path) -> SignatureInfo {
    SignatureInfo::unsigned(-1)
}

#[cfg(windows)]
fn win_verify_trust(wide_path: &[u16]) -> i32 {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR::from_raw(wide_path.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: windows::core::PWSTR::null(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let mut policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut policy_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };

    // Always release WinVerifyTrust state data.
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut policy_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );
    }

    status
}

#[cfg(windows)]
fn extract_signer_name(wide_path: &[u16]) -> Option<String> {
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
        CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO,
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
        CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let mut encoding = windows::Win32::Security::Cryptography::CERT_QUERY_ENCODING_TYPE(0);
    let mut content_type = windows::Win32::Security::Cryptography::CERT_QUERY_CONTENT_TYPE(0);
    let mut format_type = windows::Win32::Security::Cryptography::CERT_QUERY_FORMAT_TYPE(0);
    let mut store = HCERTSTORE::default();
    let mut msg: *mut std::ffi::c_void = std::ptr::null_mut();

    let query_ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            Some(&mut encoding),
            Some(&mut content_type),
            Some(&mut format_type),
            Some(&mut store),
            Some(&mut msg),
            None,
        )
    };
    if query_ok.is_err() || msg.is_null() || store.is_invalid() {
        if !msg.is_null() {
            unsafe {
                let _ = CryptMsgClose(Some(msg));
            }
        }
        if !store.is_invalid() {
            unsafe {
                let _ = CertCloseStore(store, 0);
            }
        }
        return None;
    }

    let result = (|| -> Option<String> {
        let mut signer_info_size = 0u32;
        unsafe {
            CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_info_size).ok()?;
        }
        if signer_info_size < std::mem::size_of::<CMSG_SIGNER_INFO>() as u32
            || signer_info_size > 128 * 1024
        {
            return None;
        }

        let mut signer_buf = vec![0u8; signer_info_size as usize];
        unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                Some(signer_buf.as_mut_ptr().cast()),
                &mut signer_info_size,
            )
            .ok()?;
        }

        let signer_info = unsafe { &*(signer_buf.as_ptr() as *const CMSG_SIGNER_INFO) };
        let cert_lookup = CERT_INFO {
            Issuer: signer_info.Issuer,
            SerialNumber: signer_info.SerialNumber,
            ..Default::default()
        };

        let cert_ctx = unsafe {
            CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                Some((&cert_lookup as *const CERT_INFO).cast()),
                None,
            )
        };
        if cert_ctx.is_null() {
            return None;
        }

        let name_len =
            unsafe { CertGetNameStringW(cert_ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None) };
        let signer = if name_len > 1 {
            let mut name_buf = vec![0u16; name_len as usize];
            let written = unsafe {
                CertGetNameStringW(
                    cert_ctx,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    None,
                    Some(&mut name_buf),
                )
            };
            if written > 1 {
                Some(String::from_utf16_lossy(
                    &name_buf[..(written as usize - 1)],
                ))
            } else {
                None
            }
        } else {
            None
        };

        unsafe {
            let _ = CertFreeCertificateContext(Some(cert_ctx));
        }
        signer.filter(|s| !s.trim().is_empty())
    })();

    unsafe {
        let _ = CryptMsgClose(Some(msg));
        let _ = CertCloseStore(store, 0);
    }

    result
}
