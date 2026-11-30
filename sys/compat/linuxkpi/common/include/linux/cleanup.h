/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2024-2026 The FreeBSD Foundation
 *
 * This software was developed by Björn Zeeb under sponsorship from
 * the FreeBSD Foundation.
 */

#ifndef	_LINUXKPI_LINUX_CLEANUP_H
#define	_LINUXKPI_LINUX_CLEANUP_H

#include <linux/args.h>
#include <linux/err.h>
#include <linux/errno.h>

#define	CLEANUP_NAME(_n, _s)	__CONCAT(__CONCAT(cleanup_, _n), _s)

#define	__cleanup(_f)		__attribute__((__cleanup__(_f)))

#define	DECLARE(_n, _x)							\
    CLEANUP_NAME(_n, _t) _x __cleanup(CLEANUP_NAME(_n, _destroy)) =	\
	CLEANUP_NAME(_n, _create)

/* DEFINE_CLASS is also the name of a native kobj macro. */
#define	LINUXKPI_DEFINE_CLASS(_n, _type, _exit, _init, ...)		\
    typedef _type class_ ## _n ## _t;					\
									\
    static inline void							\
    class_ ## _n ## _destructor(class_ ## _n ## _t *_p)		\
    {									\
	_type _T = *_p;							\
									\
	_exit;								\
    }									\
									\
    static inline _type							\
    class_ ## _n ## _constructor(__VA_ARGS__)				\
    {									\
	return (_init);							\
    }

#define	CLASS(_n, _var)							\
    class_ ## _n ## _t _var __cleanup(class_ ## _n ## _destructor) =	\
	class_ ## _n ## _constructor

/*
 * Note: "_T" are special as they are exposed into common code for
 * statements.  Extra care should be taken when changing the code.
 */
#define	DEFINE_GUARD(_n, _dt, _lock, _unlock)				\
									\
    typedef _dt CLEANUP_NAME(_n, _t);					\
									\
    static inline _dt							\
    CLEANUP_NAME(_n, _create)( _dt _T)					\
    {									\
	_dt c;								\
									\
	c = ({ _lock; _T; });						\
	return (c);							\
    }									\
									\
    static inline void							\
    CLEANUP_NAME(_n, _destroy)(_dt *t)					\
    {									\
	_dt _T;								\
									\
	_T = *t;							\
	if (_T) { _unlock; };						\
    }									\
    _DEFINE_CLEANUP_IS_CONDITIONAL(_n, false);				\
    _DEFINE_GUARD_LOCK_PTR(_n, _T)

#define	DEFINE_GUARD_COND_4(_n, _suffix, _lock, _success)		\
    typedef CLEANUP_NAME(_n, _t) CLEANUP_NAME(_n ## _suffix, _t);	\
									\
    static inline CLEANUP_NAME(_n, _t)					\
    CLEANUP_NAME(_n ## _suffix, _create)(CLEANUP_NAME(_n, _t) _T)	\
    {									\
	int _RET;							\
									\
	if (_T == NULL)							\
		return (ERR_PTR(-EBUSY));				\
	_RET = (_lock);							\
	if (_success)							\
		return (_T);						\
	return (ERR_PTR(_RET < 0 ? _RET : -EBUSY));			\
    }									\
									\
    static inline void							\
    CLEANUP_NAME(_n ## _suffix, _destroy)(CLEANUP_NAME(_n, _t) *_T)	\
    {									\
	if (!IS_ERR_OR_NULL(*_T))					\
		CLEANUP_NAME(_n, _destroy)(_T);				\
    }									\
    _DEFINE_CLEANUP_IS_CONDITIONAL(_n ## _suffix, true);			\
    _DEFINE_GUARD_LOCK_PTR(_n ## _suffix, _T)

#define	DEFINE_GUARD_COND_3(_n, _suffix, _lock)				\
    DEFINE_GUARD_COND_4(_n, _suffix, _lock, _RET)
#define	DEFINE_GUARD_COND(...)						\
    CONCATENATE(DEFINE_GUARD_COND_, COUNT_ARGS(__VA_ARGS__))(__VA_ARGS__)

#define	ACQUIRE(_n, _var)	DECLARE(_n, _var)
#define	ACQUIRE_ERR(_n, _var)	PTR_ERR_OR_ZERO(*(_var))

/* We need to keep these calls unique. */
#define	_guard(_n, _x)							\
    DECLARE(_n, _x)
#define	guard(_n)							\
    _guard(_n, __CONCAT(guard_ ## _n ## _, __COUNTER__))

#define	DEFINE_FREE(_n, _t, _f)						\
    static inline void							\
    __free_ ## _n(void *p)						\
    {									\
	_t _T;								\
									\
	_T = *(_t *)p;							\
	_f;								\
    }

#define	__free(_n)		__cleanup(__free_##_n)

/*
 * Our initial version go broken up.  Some simplifications like using
 * "bool" for the lock had to be changed to a more general type.
 * _T is still special and, like other bits, may not always be used,
 * so tag with __unused (or better the LinuxKPI __maybe_unused).
 */
#define	_DEFINE_LOCK_GUARD_0(_n, _lock)					\
    static inline CLEANUP_NAME(_n, _t)					\
    CLEANUP_NAME(_n, _create)(void)					\
    {									\
	CLEANUP_NAME(_n, _t) _tmp;					\
	CLEANUP_NAME(_n, _t) *_T __maybe_unused;			\
									\
	_tmp.lock = (void *)1;						\
	_T = &_tmp;							\
	_lock;								\
	return (_tmp);							\
    }

#define	_DEFINE_LOCK_GUARD_1(_n, _type, _lock)				\
    static inline CLEANUP_NAME(_n, _t)					\
    CLEANUP_NAME(_n, _create)(_type *l)					\
    {									\
	CLEANUP_NAME(_n, _t) _tmp;					\
	CLEANUP_NAME(_n, _t) *_T __maybe_unused;			\
									\
	_tmp.lock = l;							\
	_T = &_tmp;							\
	_lock;								\
	return (_tmp);							\
    }

#define	_GUARD_IS_ERR(_v)						\
    ({									\
	uintptr_t x = (uintptr_t)(void *)(_v);				\
	IS_ERR_VALUE(x);						\
    })

#define	__is_cond_ptr(_n)						\
    CLEANUP_NAME(_n, _is_cond)
#define	__guard_ptr(_n)							\
    CLEANUP_NAME(_n, _lock_ptr)

#define	_DEFINE_CLEANUP_IS_CONDITIONAL(_n, _b)				\
    static const bool CLEANUP_NAME(_n, _is_cond) __maybe_unused = _b

#define	_DEFINE_GUARD_LOCK_PTR(_n, _lp)					\
    static inline __maybe_unused void *						\
    CLEANUP_NAME(_n, _lock_ptr)(CLEANUP_NAME(_n, _t) *_T)		\
    {									\
	void *_p;							\
									\
	_p = (void *)(uintptr_t)*(_lp);					\
	if (IS_ERR(_p))							\
		_p = NULL;						\
	return (_p);							\
    }

#define	_DEFINE_UNLOCK_GUARD(_n, _type, _unlock, ...)			\
    typedef struct {							\
	_type *lock;							\
	__VA_ARGS__;							\
    } CLEANUP_NAME(_n, _t);	    					\
									\
    static inline void							\
    CLEANUP_NAME(_n, _destroy)(CLEANUP_NAME(_n, _t) *_T)		\
    {									\
	if (!_GUARD_IS_ERR(_T->lock)) {					\
	    _unlock;							\
	}								\
    }									\
									\
    _DEFINE_GUARD_LOCK_PTR(_n, &_T->lock)

#define	DEFINE_LOCK_GUARD_0(_n, _lock, _unlock, ...)			\
    _DEFINE_CLEANUP_IS_CONDITIONAL(_n, false);				\
    _DEFINE_UNLOCK_GUARD(_n, void, _unlock, __VA_ARGS__)		\
    _DEFINE_LOCK_GUARD_0(_n, _lock)

/* This allows the type to be set. */
#define	DEFINE_LOCK_GUARD_1(_n, _t, _lock, _unlock, ...)		\
    _DEFINE_CLEANUP_IS_CONDITIONAL(_n, false);				\
    _DEFINE_UNLOCK_GUARD(_n, _t, _unlock, __VA_ARGS__)			\
    _DEFINE_LOCK_GUARD_1(_n, _t, _lock)

#define	_scoped_cleanup(_decl, _check, _l)				\
    for (_decl; _check; ({ goto _l; }))					\
		if (0) {						\
_l:									\
			break;						\
		} else

#define	scoped_guard(_n, ...)						\
    _scoped_cleanup(DECLARE(_n, _scoped)(__VA_ARGS__),			\
	!__is_cond_ptr(_n) || __guard_ptr(_n)(&_scoped) != NULL,		\
	__CONCAT(___label_, __COUNTER__))

#define	linuxkpi_scoped_class(_n, ...)					\
    _scoped_cleanup(CLASS(_n, _scoped)(__VA_ARGS__),			\
	class_ ## _n ## _lock_ptr(&_scoped) != NULL,			\
	__CONCAT(___label_, __COUNTER__))

#endif	/* _LINUXKPI_LINUX_CLEANUP_H */
