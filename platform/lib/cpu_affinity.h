#ifndef NETOS_CPU_AFFINITY_H
#define NETOS_CPU_AFFINITY_H

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * @brief - Return the number of CPUs.
 *
 * @return non-zero value on success and 0 on failure.
 */
uint32_t netos_get_num_cpu(void);

/**
 * @brief - Attach the thread to a CPU.
 *
 * @param [in] cpu_no - cpu number.
 * @param [in] tid - thread id.
 *
 * @return NETOS_STATUS_SUCCESS on success and error code on failure.
 */
netos_status_t netos_attach_thread_to_cpu(uint32_t cpu_no, pthread_t *tid);

#if defined(__cplusplus)
}
#endif

#endif

