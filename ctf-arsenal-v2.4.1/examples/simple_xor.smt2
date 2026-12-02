; Esempio CTF: recupera un byte x tale che x XOR 0x20 = 0x42,
; mantenendo l'input nel range ASCII stampabile.
(set-logic QF_BV)
(declare-fun x () (_ BitVec 8))
(assert (= (bvxor x #x20) #x42))
(assert (bvuge x #x20))
(assert (bvule x #x7e))
