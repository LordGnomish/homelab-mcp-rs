//! Pure external storage-anchor policy; no persistence, crypto, target commands,
//! actual CAS service or target health. Authenticated bindings are trusted inputs.
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Anchor { pub journal:u64, pub target:u64, pub seq:u64, pub head:[u8;32], pub state:[u8;32] }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation { pub owner:u64, pub request:u64, pub old:Anchor, pub new:Anchor, pub event:[u8;32], pub expiry:u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub inspector:u64, pub request:u64, pub local:Anchor, pub event:[u8;32],
    pub observed_at:u64, pub file_synced:bool, pub dir_synced:bool,
    pub snapshot_verified:bool, pub exact_no_extra_entries:bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Recovery { pub owner:u64, pub reservation:Reservation, pub approved_at:u64, pub expiry:u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { Auth,Identity,Sequence,Replay,Full,Busy,Phase,Expired,Stale,Conflict,Evidence }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending { reservation:Reservation, reserved_at:u64, held:bool }
pub struct Policy {
    anchor:Anchor, owner:u64, inspector:u64, capacity:usize,
    used:BTreeSet<u64>, pending:Option<Pending>,
}
fn nonzero(d:[u8;32])->bool { d!=[0;32] }
fn valid(a:Anchor)->bool { a.journal!=0 && a.target!=0 && nonzero(a.head) && nonzero(a.state) }
impl Policy {
    pub fn new(anchor:Anchor,owner:u64,inspector:u64,capacity:usize)->Result<Self,Error> {
        if !valid(anchor) || owner==0 || inspector==0 || owner==inspector || capacity==0 { return Err(Error::Identity); }
        Ok(Self{anchor,owner,inspector,capacity,used:BTreeSet::new(),pending:None})
    }
    pub fn anchor(&self)->Anchor { self.anchor }
    pub fn pending(&self)->bool { self.pending.is_some() }
    pub fn held(&self)->bool { self.pending.is_some_and(|p|p.held) }
    pub fn reserve(&mut self, r:Reservation, binding:Option<Reservation>, now:u64)->Result<(),Error>{
        if binding!=Some(r) || r.owner!=self.owner {return Err(Error::Auth);}
        if self.pending.is_some() {return Err(Error::Busy);}
        if r.request==0 || !valid(r.new) || !nonzero(r.event) || r.new.journal!=r.old.journal || r.new.target!=r.old.target || r.new.head==r.old.head {return Err(Error::Identity);}
        if r.old!=self.anchor {return Err(Error::Conflict);}
        if r.old.seq.checked_add(1)!=Some(r.new.seq) {return Err(Error::Sequence);}
        if now>=r.expiry {return Err(Error::Expired);}
        if self.used.contains(&r.request) {return Err(Error::Replay);}
        if self.used.len()>=self.capacity {return Err(Error::Full);}
        self.used.insert(r.request);
        self.pending=Some(Pending{reservation:r,reserved_at:now,held:false});
        Ok(())
    }
    /// Explicit interruption locks the exact reservation, never reissues work.
    pub fn interrupt(&mut self) -> Result<(),Error> {
        let p=self.pending.as_mut().ok_or(Error::Phase)?;
        p.held=true;
        Ok(())
    }
    fn verify(&mut self, p:Pending, e:Evidence, auth:Option<Evidence>, now:u64)->Result<(),Error> {
        if auth!=Some(e) || e.inspector!=self.inspector {return Err(Error::Auth);}
        let r=p.reservation;
        let error=if self.anchor!=r.old {Some(Error::Conflict)}
        else if e.observed_at<=p.reserved_at || e.observed_at>now || now-e.observed_at>30 {Some(Error::Stale)}
        else if e.request!=r.request || e.local!=r.new || e.event!=r.event || !e.file_synced || !e.dir_synced || !e.snapshot_verified || !e.exact_no_extra_entries {Some(Error::Evidence)}
        else {None};
        if let Some(err)=error {self.interrupt()?;return Err(err);}
        Ok(())
    }
    /// Commits only the reserved storage digest; never authorizes target actions.
    pub fn advance(&mut self,e:Evidence,auth:Option<Evidence>,now:u64)->Result<Anchor,Error> {
        let p=self.pending.ok_or(Error::Phase)?;
        if p.held {return Err(Error::Phase);}
        if now>=p.reservation.expiry {self.interrupt()?;return Err(Error::Expired);}
        self.verify(p,e,auth,now)?;
        self.anchor=p.reservation.new;
        self.pending=None;
        Ok(self.anchor)
    }
    /// Separate exact owner-authorized recovery with independent evidence.
    /// No local append, journal repair or mutation replay occurs here.
    pub fn recover(&mut self,a:Recovery,binding:Option<Recovery>,e:Evidence,auth:Option<Evidence>,now:u64)->Result<Anchor,Error>{
        let p=self.pending.ok_or(Error::Phase)?;
        if !p.held {return Err(Error::Phase);}
        if binding!=Some(a)||a.owner!=self.owner||a.reservation!=p.reservation {return Err(Error::Auth);}
        if a.approved_at<p.reserved_at || a.approved_at>now || now>=a.expiry {return Err(Error::Expired);}
        if e.observed_at<=a.approved_at {return Err(Error::Stale);}
        self.verify(p,e,auth,now)?;
        self.anchor=p.reservation.new;
        self.pending=None;
        Ok(self.anchor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn a(n:u8)->Anchor {Anchor{journal:1,target:2,seq:n as u64,head:[n;32],state:[n+1;32]}}
    fn r(n:u8)->Reservation {Reservation{owner:3,request:n as u64,old:a(n),new:a(n+1),event:[9;32],expiry:100}}
    fn policy()->Policy {Policy::new(a(7),3,4,8).unwrap()}
    fn reserve(p:&mut Policy)->Reservation {let r=r(7);p.reserve(r,Some(r),10).unwrap();r}
    fn e(r:Reservation)->Evidence {Evidence{inspector:4,request:r.request,local:r.new,event:r.event,observed_at:11,file_synced:true,dir_synced:true,snapshot_verified:true,exact_no_extra_entries:true}}
    fn wrong_evidence(mut f:impl FnMut(&mut Evidence)) {let mut p=policy();let r=reserve(&mut p);let mut e=e(r);f(&mut e);assert_eq!(p.advance(e,Some(e),11),Err(Error::Evidence));assert!(p.held());assert_eq!(p.anchor(),r.old);}
    #[test] fn reserve_does_not_move_anchor(){let mut p=policy();let r=reserve(&mut p);assert_eq!(p.anchor(),r.old);assert!(p.pending());}
    #[test] fn exact_advance(){let mut p=policy();let r=reserve(&mut p);let e=e(r);assert_eq!(p.advance(e,Some(e),11),Ok(r.new));assert!(!p.pending());}
    #[test] fn wrong_owner(){let mut p=policy();let mut r=r(7);r.owner=9;assert_eq!(p.reserve(r,Some(r),10),Err(Error::Auth));}
    #[test] fn unbound_intent(){let mut p=policy();assert_eq!(p.reserve(r(7),None,10),Err(Error::Auth));}
    #[test] fn wrong_target(){let mut p=policy();let mut r=r(7);r.new.target=9;assert_eq!(p.reserve(r,Some(r),10),Err(Error::Identity));}
    #[test] fn seq_gap(){let mut p=policy();let mut r=r(7);r.new.seq=9;assert_eq!(p.reserve(r,Some(r),10),Err(Error::Sequence));}
    #[test] fn stale_anchor(){let mut p=policy();let r=r(6);assert_eq!(p.reserve(r,Some(r),10),Err(Error::Conflict));}
    #[test] fn second_reservation(){let mut p=policy();let r=reserve(&mut p);assert_eq!(p.reserve(r,Some(r),10),Err(Error::Busy));}
    #[test] fn zero_digest(){let mut p=policy();let mut r=r(7);r.event=[0;32];assert_eq!(p.reserve(r,Some(r),10),Err(Error::Identity));}
    #[test] fn expired_reserve(){let mut p=policy();let r=r(7);assert_eq!(p.reserve(r,Some(r),100),Err(Error::Expired));}
    #[test] fn forged_head(){wrong_evidence(|e|e.local.head=[33;32]);}
    #[test] fn extra_entry(){wrong_evidence(|e|e.exact_no_extra_entries=false);}
    #[test] fn file_not_synced(){wrong_evidence(|e|e.file_synced=false);}
    #[test] fn dir_not_synced(){wrong_evidence(|e|e.dir_synced=false);}
    #[test] fn snapshot_not_verified(){wrong_evidence(|e|e.snapshot_verified=false);}
    #[test] fn wrong_state(){wrong_evidence(|e|e.local.state=[33;32]);}
    #[test] fn wrong_event(){wrong_evidence(|e|e.event=[33;32]);}
    #[test] fn wrong_request(){wrong_evidence(|e|e.request=33);}
    #[test] fn old_observation(){let mut p=policy();let r=reserve(&mut p);let mut e=e(r);e.observed_at=10;assert_eq!(p.advance(e,Some(e),11),Err(Error::Stale));assert!(p.held());}
    #[test] fn unauthorized_observation_no_hold(){let mut p=policy();let r=reserve(&mut p);let e=e(r);assert_eq!(p.advance(e,None,11),Err(Error::Auth));assert!(!p.held());}
    #[test] fn cas_conflict(){let mut p=policy();let r=reserve(&mut p);p.anchor=a(8);let e=e(r);assert_eq!(p.advance(e,Some(e),11),Err(Error::Conflict));assert_eq!(p.anchor(),a(8));}
    #[test] fn expired_advance_stays_held(){let mut p=policy();let r=reserve(&mut p);let e=e(r);assert_eq!(p.advance(e,Some(e),100),Err(Error::Expired));assert!(p.held());}
    #[test] fn interrupted_requires_new_owner_binding(){let mut p=policy();let r=reserve(&mut p);p.interrupt().unwrap();let e=e(r);assert_eq!(p.advance(e,Some(e),11),Err(Error::Phase));let a=Recovery{owner:3,reservation:r,approved_at:10,expiry:20};assert_eq!(p.recover(a,None,e,Some(e),11),Err(Error::Auth));assert!(p.held());}
    #[test] fn explicit_exact_recovery(){let mut p=policy();let r=reserve(&mut p);p.interrupt().unwrap();let e=e(r);let a=Recovery{owner:3,reservation:r,approved_at:10,expiry:20};assert_eq!(p.recover(a,Some(a),e,Some(e),11),Ok(r.new));}
    #[test] fn recovery_requires_observation_after_approval(){let mut p=policy();let r=reserve(&mut p);p.interrupt().unwrap();let e=e(r);let a=Recovery{owner:3,reservation:r,approved_at:11,expiry:20};assert_eq!(p.recover(a,Some(a),e,Some(e),11),Err(Error::Stale));assert!(p.held());}
    #[test] fn replay_after_advance(){let mut p=policy();let rr=reserve(&mut p);let e=e(rr);p.advance(e,Some(e),11).unwrap();let mut next=r(8);next.request=rr.request;assert_eq!(p.reserve(next,Some(next),12),Err(Error::Replay));}
    #[test] fn capacity_never_evicts(){let mut p=Policy::new(a(7),3,4,1).unwrap();let rr=reserve(&mut p);let e=e(rr);p.advance(e,Some(e),11).unwrap();let next=r(8);assert_eq!(p.reserve(next,Some(next),12),Err(Error::Full));}
}
