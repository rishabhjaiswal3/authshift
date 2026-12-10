// Disposable counter fixture. Nothing here accepts deposits or owns SPL assets.
use solana_program::{
    account_info::AccountInfo, clock::Clock, entrypoint, entrypoint::ProgramResult, hash::hash,
    program_error::ProgramError, pubkey, pubkey::Pubkey, sysvar::Sysvar,
};
use solana_falcon512::{
    Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature, FALCON_512_PREPARED_PUBKEY_LEN,
    FALCON_512_PUBKEY_LEN, FALCON_512_SIGNATURE_LEN,
};

entrypoint!(process);
const VECTOR: Pubkey = pubkey!("vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV");
const MAGIC: &[u8;8] = b"ASCTRL01";
const LEN: usize = 1152;
const AUTH: ProgramError = ProgramError::Custom(6001);
const BAD_SIG: ProgramError = ProgramError::Custom(6002);
const STALE: ProgramError = ProgramError::Custom(6003);
const BAD_STATE: ProgramError = ProgramError::InvalidAccountData;
const BAD: ProgramError = ProgramError::InvalidInstructionData;

fn number(data: &[u8], at: usize) -> Result<u64, ProgramError> {
    Ok(u64::from_le_bytes(data.get(at..at+8).ok_or(BAD)?.try_into().map_err(|_| BAD)?))
}
fn bump(data: &mut [u8], at: usize) -> ProgramResult {
    let next = number(data,at)?.checked_add(1).ok_or(BAD_STATE)?;
    data[at..at+8].copy_from_slice(&next.to_le_bytes());
    Ok(())
}
fn authorized(data: &[u8], account: &AccountInfo) -> ProgramResult {
    if !account.is_signer || data[9..41] != account.key.to_bytes() {return Err(AUTH);}
    Ok(())
}
// Separate frame from `process`. Falcon verification borrows the prepared key and
// signature in place so those values do not sit on this function's stack.
#[inline(never)]
fn verify_falcon(program: &Pubkey, state: &Pubkey, data: &[u8], ix: &[u8]) -> ProgramResult {
    if ix.len()!=17+FALCON_512_SIGNATURE_LEN {return Err(BAD);}
    let expiry=number(ix,9)?;
    let now=Clock::get()?.slot;
    if number(ix,1)?!=number(data,81)? || expiry<now || expiry>now.saturating_add(600) {return Err(STALE);}
    let prepared_bytes: &[u8; FALCON_512_PREPARED_PUBKEY_LEN] = data
        .get(128..128+FALCON_512_PREPARED_PUBKEY_LEN).ok_or(BAD_STATE)?.try_into().map_err(|_| BAD_STATE)?;
    // Account data is 8-byte aligned and this offset is a multiple of 8.
    let prepared=unsafe { Falcon512PreparedPubkey::<false>::from_ref(prepared_bytes) };
    let signature_bytes: &[u8; FALCON_512_SIGNATURE_LEN] = ix
        .get(17..17+FALCON_512_SIGNATURE_LEN).ok_or(BAD)?.try_into().map_err(|_| BAD)?;
    let signature=Falcon512Signature::from_ref(signature_bytes);
    let digest=solana_program::hash::hashv(&[b"AUTHSHIFT/Falcon/v1",program.as_ref(),state.as_ref(),
        &data[41..73],&data[96..128],&data[73..81],&ix[..17]]);
    if !signature.verify_with_prepared(digest.as_ref(),prepared) {return Err(BAD_SIG);}
    Ok(())
}
#[inline(never)]
fn register(data: &mut [u8], ix: &[u8]) -> ProgramResult {
    if data[8]!=0 || ix.len()!=1+FALCON_512_PUBKEY_LEN {return Err(AUTH);}
    data[96..128].copy_from_slice(hash(&ix[1..]).as_ref());
    write_prepared(&mut data[128..], &ix[1..])?;
    bump(data,81)
}
#[inline(never)]
fn write_prepared(dest: &mut [u8], wire: &[u8]) -> ProgramResult {
    let pk=Falcon512Pubkey::<false>::try_from(wire).map_err(|_|BAD)?;
    let prepared=pk.try_prepare_pubkey().map_err(|_|BAD)?;
    let bytes=prepared.as_bytes();
    if dest.len()<bytes.len() {return Err(BAD_STATE);}
    dest[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}
fn vector_signer(a: &AccountInfo) -> ProgramResult {
    if !a.is_signer || a.owner!=&VECTOR {return Err(AUTH);}
    let d=a.try_borrow_data()?;
    if !((d.len()==1100 && d[72]==4) || (d.len()==21932 && d[72]==5)) {return Err(AUTH);}
    let addr=Pubkey::create_program_address(&[b"vector",&d[72..73],&d[32..64],&d[73..74]],&VECTOR)
        .map_err(|_| AUTH)?;
    if addr!=*a.key {return Err(AUTH);}
    Ok(())
}
pub fn process(program: &Pubkey, accounts: &[AccountInfo], ix: &[u8]) -> ProgramResult {
    let state=accounts.first().ok_or(BAD)?;
    if state.owner!=program || !state.is_writable || state.data_len()!=LEN {return Err(BAD_STATE);}
    let op=*ix.first().ok_or(BAD)?;
    let mut d=state.try_borrow_mut_data()?;
    if op==0 {
        let owner=accounts.get(1).ok_or(AUTH)?;
        if ix.len()!=33 || !state.is_signer || !owner.is_signer || state.key==owner.key || d.iter().any(|&x|x!=0) {return Err(AUTH);}
        d[..8].copy_from_slice(MAGIC); d[9..41].copy_from_slice(owner.key.as_ref());
        d[41..73].copy_from_slice(&ix[1..]); d[73..81].copy_from_slice(&42u64.to_le_bytes());
        return Ok(());
    }
    if &d[..8]!=MAGIC {return Err(BAD_STATE);}
    match op {
        1 => { // Register a candidate key; control remains with the classical owner.
            authorized(&d,accounts.get(1).ok_or(AUTH)?)?;
            register(&mut d,ix)
        }
        2 => { // Atomic consent by old and proposed authorities. No change to application value.
            if d[8]!=0 || d[96..128].iter().all(|&x|x==0) {return Err(AUTH);}
            authorized(&d,accounts.get(1).ok_or(AUTH)?)?;
            verify_falcon(program,state.key,&d,ix)?;
            d.copy_within(96..128,9); d[8]=1; bump(&mut d,81)
        }
        3 => { // Operation available only before migration.
            if d[8]!=0 || ix.len()!=1 {return Err(AUTH);}
            authorized(&d,accounts.get(1).ok_or(AUTH)?)?;
            bump(&mut d,73)?; bump(&mut d,81)
        }
        4 => {
            if d[8]!=1 {return Err(AUTH);}
            verify_falcon(program,state.key,&d,ix)?;
            bump(&mut d,73)?; bump(&mut d,81)
        }
        5 => { // Old signer and verified Vector PDA must both authorize this CPI.
            if d[8]!=0 || ix.len()!=1 {return Err(AUTH);}
            authorized(&d,accounts.get(1).ok_or(AUTH)?)?;
            let dst=accounts.get(2).ok_or(AUTH)?;vector_signer(dst)?;
            d[9..41].copy_from_slice(dst.key.as_ref());d[8]=2;bump(&mut d,81)
        }
        6 => {
            if d[8]!=2 || ix.len()!=1 {return Err(AUTH);}
            let dst=accounts.get(1).ok_or(AUTH)?;authorized(&d,dst)?;vector_signer(dst)?;
            bump(&mut d,73)?;bump(&mut d,81)
        }
        _=>Err(BAD),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checked_counter_rejects_overflow() {
        let mut data = u64::MAX.to_le_bytes();
        assert!(bump(&mut data,0).is_err());
        assert_eq!(number(&data,0).unwrap(),u64::MAX);
    }
    #[test]
    fn handover_and_legacy_use_different_opcodes() {
        let program=Pubkey::new_unique(); let address=Pubkey::new_unique(); let user=Pubkey::new_unique();
        let mut data=vec![0u8;LEN]; let mut balance=1; let mut user_balance=1; let mut empty=[];
        let state=AccountInfo::new(&address,true,true,&mut balance,&mut data,&program,false,0);
        let owner=AccountInfo::new(&user,true,false,&mut user_balance,&mut empty,&program,false,0);
        let accounts=[state.clone(),owner.clone()];
        assert!(process(&program,&accounts,&[0u8;33]).is_ok());
        assert!(process(&program,&accounts,&[0u8;33]).is_err());
        assert!(process(&program,&accounts,&[3]).is_ok());
        assert_eq!(number(&state.try_borrow_data().unwrap(),73).unwrap(),43);
        state.try_borrow_mut_data().unwrap()[8]=1;
        assert_eq!(process(&program,&accounts,&[3]),Err(AUTH));
        assert_eq!(number(&state.try_borrow_data().unwrap(),73).unwrap(),43);
    }
}
